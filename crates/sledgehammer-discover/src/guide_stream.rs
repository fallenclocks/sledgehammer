//! One privacy-limited reply per length-prefixed chunk from the live recorder.
use std::io::{self, Read, Write};

use serde::Serialize;
use sledgehammer_trace::{format::TraceStream, transitions::BREAKING_EVENTS, Trace};

const WINDOW_MS: u32 = 100;

#[derive(Default, Serialize)]
struct Summary {
    ready: bool,
    window_ms: u32,
    leaf: bool,
    clock: u64,
    markers: Vec<u64>,
    focused: bool,
    safe_since: u64,
    partial: bool,
}

impl Summary {
    fn update(&mut self, batch: &Trace) -> io::Result<()> {
        self.markers.clear();
        self.partial = batch.truncated;
        for window in &batch.windows {
            let width = u64::from(WINDOW_MS);
            let end = window
                .t
                .checked_add(width)
                .ok_or_else(|| io::Error::other("invalid window time"))?;
            self.leaf |= !window.leaf.is_empty();
            if window.t != self.clock {
                self.safe_since = self.safe_since.max(window.t).max(self.clock);
            }
            self.clock = self.clock.max(end);
            if window.t % width != 0
                || window.samples == 0
                || window.hits.is_empty()
                || window.leaf.is_empty()
                || window
                    .leaf
                    .iter()
                    .any(|&(rva, count)| rva == 0 || count == 0)
            {
                self.safe_since = self.safe_since.max(end);
            }
        }
        for event in &batch.events {
            match (event.kind.as_str(), event.detail.as_str()) {
                ("marker", _) => {
                    self.markers.push(event.t);
                    continue;
                }
                ("focus", "lost") | ("focus_lost", _) => self.focused = false,
                ("focus", "gained") | ("focus_gained", _) => self.focused = true,
                (kind, _) if BREAKING_EVENTS.contains(&kind) => {}
                _ => continue,
            }
            self.safe_since = self.safe_since.max(event.t);
        }
        Ok(())
    }
}

pub fn run(sha: &str) -> io::Result<()> {
    serve(sha, io::stdin().lock(), io::stdout().lock())
}

fn serve(sha: &str, mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    if !sledgehammer_scan::is_valid_sha256(sha) || sledgehammer_trace::format::VERSION != 2 {
        return Err(io::Error::other(
            "need a valid build digest and v2 recorder",
        ));
    }
    let mut stream = TraceStream::new(WINDOW_MS, &sha.to_ascii_lowercase());
    let mut summary = Summary {
        focused: true,
        window_ms: WINDOW_MS,
        ..Summary::default()
    };
    let mut frame = Vec::new();
    let mut prefix = [0; 4];
    while input.read(&mut prefix[..1])? != 0 {
        input.read_exact(&mut prefix[1..])?;
        let len = u32::from_le_bytes(prefix) as usize;
        if len > 1024 * 1024 {
            return Err(io::Error::other("frame exceeds 1 MiB"));
        }
        frame.resize(len, 0);
        input.read_exact(&mut frame)?;
        let batch = stream.push(&frame).map_err(io::Error::other)?;
        summary.ready = stream.ready();
        summary.update(&batch)?;
        serde_json::to_writer(&mut output, &summary)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_trace::TraceWriter;

    fn framed(bytes: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(bytes.len()).unwrap().to_le_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn every_byte_split() {
        let sha = "a".repeat(64);
        let mut writer = TraceWriter::new(Vec::new(), 100, &sha).unwrap();
        writer.input(80, 4356, true).unwrap();
        writer.event(85, "marker", "private").unwrap();
        writer
            .window_with_leaf(0, 1, &mut [(4096, 1)], &mut [(4096, 1)])
            .unwrap();
        writer.event(111, "focus", "lost").unwrap();
        writer.event(115, "focus", "gained").unwrap();
        writer.event(120, "pause", "").unwrap();
        writer.window(200, 0, &mut []).unwrap();
        let bytes = writer.finish().unwrap();
        let input: Vec<_> = bytes.chunks(1).flat_map(framed).collect();
        let mut output = Vec::new();
        serve(&sha, &input[..], &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("private") && !text.contains("4356"));
        let replies: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), bytes.len());
        assert_eq!(replies[0]["partial"], true);
        assert_eq!(replies[0]["ready"], false);
        assert_eq!(
            replies
                .iter()
                .flat_map(|r| r["markers"].as_array().unwrap())
                .collect::<Vec<_>>(),
            vec![&serde_json::json!(85)]
        );
        assert!(replies
            .iter()
            .any(|r| r["focused"] == false && r["safe_since"] == 111));
        assert!(replies
            .iter()
            .any(|r| r["focused"] == true && r["safe_since"] == 120));
        assert_eq!(
            replies.last().unwrap(),
            &serde_json::json!({"ready":true,"window_ms":100,"leaf":true,"clock":300,"markers":[],"focused":true,"safe_since":300,"partial":false})
        );
    }

    #[test]
    fn rejects_wrong_header_and_invalid_frames() {
        let sha = "a".repeat(64);
        let mut bytes = TraceWriter::new(Vec::new(), 100, &sha)
            .unwrap()
            .finish()
            .unwrap();
        assert!(serve(&"b".repeat(64), &framed(&bytes)[..], io::sink()).is_err());
        bytes[8] = 1;
        assert!(serve(&sha, &framed(&bytes)[..], io::sink()).is_err());
        assert!(serve(&sha, &[255; 4][..], io::sink()).is_err());
        assert!(serve(&sha, &[1, 0, 0, 0][..], io::sink()).is_err());
    }
}
