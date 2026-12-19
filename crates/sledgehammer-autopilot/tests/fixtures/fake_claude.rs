// A fake `claude` for the model-runner tests. Plain std, so the tests can build it with
// rustc on any platform. It never talks to a model: it plays back a script.
//
// Where it looks: the folder `fake-claude` in its working directory (the run folder).
// Invocation number N (counted by the `N.args` files already there) does this:
//   * writes its arguments, one per line, to `N.args` and its stdin to `N.stdin`;
//   * with `N.linger_ms`, starts a copy of itself that writes `N.lingerer_started`, waits
//     that many milliseconds and then writes `N.lingered` (as node or an MCP server
//     started by `claude` would outlive a kill of `claude` alone);
//   * sleeps `N.sleep_ms` milliseconds, when that file exists;
//   * appends the lines of `N.append` to `../journal.jsonl` of the working directory
//     (`{seq}` becomes the line's number), as the MCP server would;
//   * prints `N.out` to stdout and exits with the code in `N.exit` (default 0).
// With no `N.out` it prints a complaint to stderr and exits 99.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// The copy started for `N.linger_ms`: it says it is up, waits, then leaves its mark.
fn linger(marker: PathBuf) {
    let ms: u64 = std::env::var("FAKE_CLAUDE_LINGER_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    fs::write(marker.with_extension("lingerer_started"), b"").expect("write started mark");
    std::thread::sleep(std::time::Duration::from_millis(ms));
    fs::write(&marker, b"").expect("write lingered mark");
}

fn main() {
    if let Some(marker) = std::env::var_os("FAKE_CLAUDE_LINGER") {
        linger(PathBuf::from(marker));
        return;
    }
    let cwd = std::env::current_dir().expect("cwd");
    let dir = cwd.join("fake-claude");
    fs::create_dir_all(&dir).expect("script folder");
    let n = fs::read_dir(&dir)
        .expect("read script folder")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".args"))
        .count();
    let args: Vec<String> = std::env::args().skip(1).collect();
    fs::write(dir.join(format!("{n}.args")), args.join("\n")).expect("write args");
    let mut stdin = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin);
    fs::write(dir.join(format!("{n}.stdin")), stdin).expect("write stdin");

    let file = |ext: &str| -> PathBuf { dir.join(format!("{n}.{ext}")) };
    if let Ok(ms) = fs::read_to_string(file("linger_ms")) {
        Command::new(std::env::current_exe().expect("own path"))
            .env("FAKE_CLAUDE_LINGER", file("lingered"))
            .env("FAKE_CLAUDE_LINGER_MS", ms.trim())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the lingering copy");
    }
    if let Ok(ms) = fs::read_to_string(file("sleep_ms")) {
        std::thread::sleep(std::time::Duration::from_millis(ms.trim().parse().unwrap_or(0)));
    }
    if let Ok(lines) = fs::read_to_string(file("append")) {
        let journal = cwd.join("journal.jsonl");
        let mut seq = fs::read_to_string(&journal)
            .map(|t| t.lines().count())
            .unwrap_or(0);
        let mut out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal)
            .expect("open journal");
        for line in lines.lines().filter(|l| !l.trim().is_empty()) {
            seq += 1;
            writeln!(out, "{}", line.replace("{seq}", &seq.to_string())).expect("append");
        }
    }
    match fs::read_to_string(file("out")) {
        Ok(text) => {
            print!("{text}");
            let _ = std::io::stdout().flush();
            let code: i32 = fs::read_to_string(file("exit"))
                .ok()
                .and_then(|t| t.trim().parse().ok())
                .unwrap_or(0);
            std::process::exit(code);
        }
        Err(_) => {
            eprintln!("fake claude: no script for invocation {n}");
            std::process::exit(99);
        }
    }
}
