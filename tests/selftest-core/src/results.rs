//! The results file: one flushed JSON line per event, appended to
//! `Sledgehammer/_runtime/selftest/results.jsonl`.
//!
//! ```json
//! {"type":"run_start","nonce":"…","scenario":"full","cases":["boot.proxy", …],"t_ms":0}
//! {"type":"case","nonce":"…","id":"boot.proxy","status":"PASS","detail":"iat","frame":0,"t_ms":3}
//! {"type":"heartbeat","nonce":"…","frame":120,"t_ms":2041}
//! {"type":"done","nonce":"…","frame":600,"t_ms":9874}
//! {"type":"shutdown","nonce":"…","frame":655,"t_ms":10630}
//! ```
//!
//! The same format as fable-ext's self-test, so one harness reads both. Lines hold IDs,
//! statuses, counts and short reasons only: never game data (`CLEAN_ROOM.md`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{json, Value};

/// Results file, relative to the Sledgehammer root folder.
pub const RESULTS_RELATIVE_PATH: &str = "_runtime/selftest/results.jsonl";

/// Longest `detail` written; longer ones are cut at a character boundary.
pub const MAX_DETAIL_BYTES: usize = 400;

/// A case's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The case began (the harness names the last started case after a crash).
    Started,
    /// Passed.
    Pass,
    /// Failed.
    Fail,
    /// Could not run here; the detail says why.
    Skip,
}

impl Status {
    /// The value written to the file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
        }
    }

    /// [`Status::Pass`] when `ok`, otherwise [`Status::Fail`].
    #[must_use]
    pub const fn from_ok(ok: bool) -> Self {
        if ok {
            Self::Pass
        } else {
            Self::Fail
        }
    }
}

fn cut(detail: &str) -> &str {
    let mut end = detail.len().min(MAX_DETAIL_BYTES);
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    &detail[..end]
}

/// Appends result lines. Write errors are ignored: a self-test must never take the game
/// down because a disk is full; the harness reports the missing lines instead.
#[derive(Debug)]
pub struct ResultsLog {
    path: PathBuf,
    file: Option<File>,
    nonce: String,
    started: Instant,
}

impl ResultsLog {
    /// Opens (creating folders as needed) the results file under `root` for appending.
    #[must_use]
    pub fn open(root: &Path, nonce: &str) -> Self {
        let path = root.join(RESULTS_RELATIVE_PATH);
        let file = path
            .parent()
            .and_then(|dir| std::fs::create_dir_all(dir).ok())
            .and_then(|()| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .ok()
            });
        Self {
            path,
            file,
            nonce: nonce.to_string(),
            started: Instant::now(),
        }
    }

    /// Where the lines go.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `true` when the file could be opened.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.file.is_some()
    }

    fn t_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn write(&mut self, mut line: Value) {
        if let Value::Object(map) = &mut line {
            map.insert("nonce".into(), Value::String(self.nonce.clone()));
            map.insert("t_ms".into(), json!(self.t_ms()));
        }
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    }

    /// The first line of a launch.
    pub fn run_start(&mut self, scenario: &str, cases: &[&str]) {
        self.write(json!({ "type": "run_start", "scenario": scenario, "cases": cases }));
    }

    /// A case event.
    pub fn case(&mut self, id: &str, status: Status, detail: &str, frame: u64) {
        self.write(json!({
            "type": "case", "id": id, "status": status.as_str(), "detail": cut(detail), "frame": frame
        }));
    }

    /// Proof of life while frames tick.
    pub fn heartbeat(&mut self, frame: u64) {
        self.write(json!({ "type": "heartbeat", "frame": frame }));
    }

    /// Every case of this launch has a final status; the harness may close the game.
    pub fn done(&mut self, frame: u64) {
        self.write(json!({ "type": "done", "frame": frame }));
    }

    /// The game is exiting through `ExitProcess`.
    pub fn shutdown(&mut self, frame: u64) {
        self.write(json!({ "type": "shutdown", "frame": frame }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn writes_one_tagged_line_per_event() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = ResultsLog::open(dir.path(), "n1");
        assert!(log.is_open());
        log.run_start("full", &["boot.proxy"]);
        log.case("boot.proxy", Status::Pass, "iat", 0);
        log.heartbeat(60);
        log.done(600);
        log.shutdown(601);
        let got = lines(log.path());
        assert_eq!(got.len(), 5);
        assert!(got.iter().all(|l| l["nonce"] == "n1" && l["t_ms"].is_u64()));
        assert_eq!(got[0]["type"], "run_start");
        assert_eq!(got[0]["cases"][0], "boot.proxy");
        assert_eq!(got[1]["status"], "PASS");
        assert_eq!(got[1]["detail"], "iat");
        assert_eq!(got[3]["type"], "done");
        assert_eq!(got[4]["type"], "shutdown");
    }

    #[test]
    fn appends_across_launches_and_cuts_long_details() {
        let dir = tempfile::tempdir().unwrap();
        ResultsLog::open(dir.path(), "a").heartbeat(1);
        let mut second = ResultsLog::open(dir.path(), "b");
        second.case("x", Status::Fail, &"é".repeat(500), 2);
        let got = lines(second.path());
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["nonce"], "a");
        let detail = got[1]["detail"].as_str().unwrap();
        assert!(detail.len() <= MAX_DETAIL_BYTES);
        assert!(detail.chars().all(|c| c == 'é'));
    }

    #[test]
    fn statuses_match_the_harness() {
        assert_eq!(Status::from_ok(true).as_str(), "PASS");
        assert_eq!(Status::from_ok(false).as_str(), "FAIL");
        assert_eq!(Status::Skip.as_str(), "SKIP");
        assert_eq!(Status::Started.as_str(), "started");
    }
}
