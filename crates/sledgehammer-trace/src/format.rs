//! The trace file: compact, append-only, written while the game runs.
//!
//! ```text
//! magic "SHTRACE1"
//! header: varint version, varint window_ms, str exe_sha256
//! records, each a tag byte then fields (all integers are LEB128 varints; dt is the
//! zigzag-coded signed difference in milliseconds from the previous record's time, so
//! a window written when it closes may carry its start time):
//!   0x01 window:     dt, samples, n, then n x (rva delta from the previous rva, count);
//!                    from version 2 also m, then m x (rva delta, count) for the leaf
//!                    counts (the innermost game function of each sample only)
//!   0x02 input:      dt, key, down (0 or 1)
//!   0x03 event:      dt, str kind, str detail
//!   0x04 screenshot: dt, str file name (stored next to the trace)
//! str = varint length + UTF-8 bytes
//! ```
//!
//! A window holds the functions seen during `window_ms` of play and how often each was
//! seen (sample counts: proportional to time spent there). Stack counts credit every
//! function on a sampled stack, so callers high up (the main loop, the task scheduler)
//! show in nearly every window; leaf counts credit only the function that was running,
//! which singles out the code doing the work. RVAs are sorted and
//! delta-coded, so a window of a few hundred functions is a few hundred bytes. A trace
//! cut short by a crash reads up to its last whole record.

use std::io::{self, Write};

use serde::{Deserialize, Serialize};

/// File magic.
pub const MAGIC: &[u8; 8] = b"SHTRACE1";
/// Format version written by [`TraceWriter`].
pub const VERSION: u64 = 2;

const TAG_WINDOW: u8 = 0x01;
const TAG_INPUT: u8 = 0x02;
const TAG_EVENT: u8 = 0x03;
const TAG_SCREENSHOT: u8 = 0x04;

/// Longest string field accepted when reading.
const MAX_STR: usize = 4096;

/// A trace could not be read.
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    /// Not a trace file.
    #[error("not a Sledgehammer trace (bad magic)")]
    BadMagic,
    /// Written by a newer format.
    #[error("trace format version {0} is newer than this reader")]
    Version(u64),
    /// The header is cut short or malformed.
    #[error("trace header is damaged")]
    Header,
    /// Streaming decoder reached its unfinished record limit.
    #[error("unfinished trace record exceeds 1 MiB")]
    RecordTooLarge,
}

/// One window of samples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    /// Start, in milliseconds since the trace began.
    pub t: u64,
    /// Samples taken in the window (0 when the source counts calls, not samples).
    pub samples: u32,
    /// Functions seen anywhere on a sampled stack and how often, by RVA, sorted.
    pub hits: Vec<(u32, u32)>,
    /// Functions that were the innermost game function of a sample and how often, by
    /// RVA, sorted. Empty in version 1 traces.
    #[serde(default)]
    pub leaf: Vec<(u32, u32)>,
}

/// A key or button changing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// Milliseconds since the trace began.
    pub t: u64,
    /// Virtual-key code, or `0x1000 + n` for controller button `n`.
    pub key: u32,
    /// `true` when pressed.
    pub down: bool,
}

/// Something that happened: a loading screen, a marker the player pressed, a step of
/// an AI play script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Milliseconds since the trace began.
    pub t: u64,
    /// Short kind, for example `load`, `marker`, `script`.
    pub kind: String,
    /// Free text.
    pub detail: String,
}

/// Event kind carrying a monotonic performance-counter anchor (`"<qpc>:<frequency>"`)
/// linking external `QueryPerformanceCounter` marks onto the trace's `t_ms` clock.
pub const QPC_ANCHOR_EVENT_KIND: &str = "qpc_anchor";

/// Performance-counter clock anchor captured at a known trace timestamp `t_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QpcAnchor {
    /// Trace timestamp in milliseconds corresponding to `qpc`.
    pub t_ms: u64,
    /// Raw `QueryPerformanceCounter` tick count.
    pub qpc: u64,
    /// Counter frequency in ticks per second (`QueryPerformanceFrequency`).
    pub frequency: u64,
}

/// A screenshot saved next to the trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Screenshot {
    /// Milliseconds since the trace began.
    pub t: u64,
    /// File name, relative to the trace.
    pub file: String,
}

/// A whole trace, in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// Window length in milliseconds.
    pub window_ms: u32,
    /// SHA-256 of the EXE the RVAs belong to.
    pub exe_sha256: String,
    /// Windows in time order.
    pub windows: Vec<Window>,
    /// Inputs in time order.
    pub inputs: Vec<Input>,
    /// Events in time order.
    pub events: Vec<Event>,
    /// Screenshots in time order.
    pub screenshots: Vec<Screenshot>,
    /// `true` when the file ended inside a record (the game crashed or was killed).
    pub truncated: bool,
}

impl Trace {
    /// Reads a trace file.
    ///
    /// # Errors
    /// Bad magic, a newer version, or a damaged header. Damage after the header only
    /// ends the trace early and sets [`Trace::truncated`].
    pub fn read(bytes: &[u8]) -> Result<Self, TraceError> {
        if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
            return Err(TraceError::BadMagic);
        }
        let mut r = Reader {
            b: bytes,
            at: MAGIC.len(),
            version: 0,
        };
        let version = r.varint().ok_or(TraceError::Header)?;
        if version > VERSION {
            return Err(TraceError::Version(version));
        }
        r.version = version;
        let window_ms = r
            .varint()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(TraceError::Header)?;
        let exe_sha256 = r.string().ok_or(TraceError::Header)?;
        let mut trace = Self {
            window_ms,
            exe_sha256,
            ..Self::default()
        };
        let mut t = 0u64;
        while r.at < r.b.len() {
            // A record is pushed only once it parsed whole.
            if r.record(&mut trace, &mut t).is_none() {
                trace.truncated = true;
                break;
            }
        }
        // Records may be written slightly out of order (a window when it closes).
        trace.windows.sort_by_key(|w| w.t);
        trace.inputs.sort_by_key(|i| i.t);
        trace.events.sort_by_key(|e| e.t);
        trace.screenshots.sort_by_key(|s| s.t);
        Ok(trace)
    }

    /// Milliseconds from the start to the end of the last window or record.
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        let w = self
            .windows
            .last()
            .map_or(0, |w| w.t + u64::from(self.window_ms));
        let i = self.inputs.last().map_or(0, |i| i.t);
        let e = self.events.last().map_or(0, |e| e.t);
        w.max(i).max(e)
    }

    /// Returns the first valid [`QpcAnchor`] recorded in [`Trace::events`], if any.
    #[must_use]
    pub fn qpc_anchor(&self) -> Option<QpcAnchor> {
        for ev in &self.events {
            if ev.kind != QPC_ANCHOR_EVENT_KIND {
                continue;
            }
            let (qpc_s, freq_s) = ev.detail.split_once(':')?;
            let qpc = qpc_s.trim().parse::<u64>().ok()?;
            let frequency = freq_s.trim().parse::<u64>().ok()?;
            if frequency > 0 {
                return Some(QpcAnchor {
                    t_ms: ev.t,
                    qpc,
                    frequency,
                });
            }
        }
        None
    }
}

/// The format version in a trace file's header, without reading the records. Version 1
/// traces carry stack counts only; version 2 adds leaf counts.
///
/// # Errors
/// Bad magic or a damaged header.
pub fn header_version(bytes: &[u8]) -> Result<u64, TraceError> {
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Err(TraceError::BadMagic);
    }
    let mut r = Reader {
        b: bytes,
        at: MAGIC.len(),
        version: 0,
    };
    r.varint().ok_or(TraceError::Header)
}

/// Incremental decoder for a recorder with a known build and window length.
/// Only an unfinished record is retained between chunks.
pub struct TraceStream {
    header: Vec<u8>,
    pending: Vec<u8>,
    last_t: u64,
}

impl TraceStream {
    /// Expect exactly the header the current recorder would write.
    #[must_use]
    pub fn new(window_ms: u32, exe_sha256: &str) -> Self {
        Self {
            header: header_bytes(window_ms, exe_sha256),
            pending: Vec::new(),
            last_t: 0,
        }
    }

    /// Whether the complete header has been validated.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.header.is_empty()
    }

    /// Return newly completed records in write order. A truncated batch
    /// indicates an unfinished header or record awaiting further bytes.
    ///
    /// # Errors
    /// Returns an error on a header mismatch or an oversized unfinished record.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Trace, TraceError> {
        let mut batch = Trace::default();
        let n = self.header.len().min(chunk.len());
        if self.header[..n] != chunk[..n] {
            return Err(TraceError::Header);
        }
        self.header.drain(..n);
        self.pending.extend_from_slice(&chunk[n..]);
        let mut r = Reader {
            b: &self.pending,
            at: 0,
            version: VERSION,
        };
        let mut consumed = 0;
        while r.at < r.b.len() && r.record(&mut batch, &mut self.last_t).is_some() {
            consumed = r.at;
        }
        self.pending.drain(..consumed);
        if self.pending.len() > 1024 * 1024 {
            return Err(TraceError::RecordTooLarge);
        }
        batch.truncated = !self.ready() || !self.pending.is_empty();
        Ok(batch)
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    version: u64,
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }

    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            v |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    fn u32(&mut self) -> Option<u32> {
        self.varint().and_then(|v| u32::try_from(v).ok())
    }

    fn string(&mut self) -> Option<String> {
        let len = usize::try_from(self.varint()?).ok()?;
        if len > MAX_STR {
            return None;
        }
        let s = self.b.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        String::from_utf8(s.to_vec()).ok()
    }

    fn pairs(&mut self) -> Option<Vec<(u32, u32)>> {
        let n = usize::try_from(self.varint()?).ok()?;
        if n > self.b.len() {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        let mut rva = 0u32;
        for _ in 0..n {
            rva = rva.checked_add(self.u32()?)?;
            out.push((rva, self.u32()?));
        }
        Some(out)
    }

    fn record(&mut self, trace: &mut Trace, t: &mut u64) -> Option<()> {
        let tag = self.byte()?;
        let z = self.varint()?;
        #[allow(clippy::cast_possible_wrap)]
        let dt = ((z >> 1) as i64) ^ -((z & 1) as i64);
        let at = t.checked_add_signed(dt)?;
        match tag {
            TAG_WINDOW => {
                let samples = self.u32()?;
                let hits = self.pairs()?;
                let leaf = if self.version >= 2 {
                    self.pairs()?
                } else {
                    Vec::new()
                };
                trace.windows.push(Window {
                    t: at,
                    samples,
                    hits,
                    leaf,
                });
            }
            TAG_INPUT => {
                let key = self.u32()?;
                let down = self.byte()? != 0;
                trace.inputs.push(Input { t: at, key, down });
            }
            TAG_EVENT => {
                let kind = self.string()?;
                let detail = self.string()?;
                trace.events.push(Event {
                    t: at,
                    kind,
                    detail,
                });
            }
            TAG_SCREENSHOT => {
                let file = self.string()?;
                trace.screenshots.push(Screenshot { t: at, file });
            }
            _ => return None,
        }
        *t = at;
        Some(())
    }
}

/// Writes a trace as it happens. Each record is written whole with one `write_all`, so
/// a crash loses at most the record in flight.
#[derive(Debug)]
pub struct TraceWriter<W: Write> {
    out: W,
    last_t: u64,
    buf: Vec<u8>,
}

fn header_bytes(window_ms: u32, exe_sha256: &str) -> Vec<u8> {
    let mut buf = MAGIC.to_vec();
    put_varint(&mut buf, VERSION);
    put_varint(&mut buf, u64::from(window_ms));
    put_str(&mut buf, exe_sha256);
    buf
}

impl<W: Write> TraceWriter<W> {
    /// Writes the header.
    ///
    /// # Errors
    /// The writer failed.
    pub fn new(mut out: W, window_ms: u32, exe_sha256: &str) -> io::Result<Self> {
        let mut buf = header_bytes(window_ms, exe_sha256);
        out.write_all(&buf)?;
        buf.clear();
        Ok(Self {
            out,
            last_t: 0,
            buf,
        })
    }

    fn begin(&mut self, tag: u8, t: u64) {
        self.buf.clear();
        self.buf.push(tag);
        #[allow(clippy::cast_possible_wrap)]
        let dt = t.wrapping_sub(self.last_t) as i64;
        self.last_t = t;
        #[allow(clippy::cast_sign_loss)]
        put_varint(&mut self.buf, ((dt << 1) ^ (dt >> 63)) as u64);
    }

    fn end(&mut self) -> io::Result<()> {
        self.out.write_all(&self.buf)
    }

    /// Writes one window with no leaf counts. `hits` need not be sorted.
    ///
    /// # Errors
    /// The writer failed.
    pub fn window(&mut self, t: u64, samples: u32, hits: &mut [(u32, u32)]) -> io::Result<()> {
        self.window_with_leaf(t, samples, hits, &mut [])
    }

    /// Writes one window: stack counts and leaf counts. Neither need be sorted.
    ///
    /// # Errors
    /// The writer failed.
    pub fn window_with_leaf(
        &mut self,
        t: u64,
        samples: u32,
        hits: &mut [(u32, u32)],
        leaf: &mut [(u32, u32)],
    ) -> io::Result<()> {
        self.begin(TAG_WINDOW, t);
        put_varint(&mut self.buf, u64::from(samples));
        put_pairs(&mut self.buf, hits);
        put_pairs(&mut self.buf, leaf);
        self.end()
    }

    /// Writes an input change.
    ///
    /// # Errors
    /// The writer failed.
    pub fn input(&mut self, t: u64, key: u32, down: bool) -> io::Result<()> {
        self.begin(TAG_INPUT, t);
        put_varint(&mut self.buf, u64::from(key));
        self.buf.push(u8::from(down));
        self.end()
    }

    /// Writes an event. Strings longer than 4096 bytes are cut.
    ///
    /// # Errors
    /// The writer failed.
    pub fn event(&mut self, t: u64, kind: &str, detail: &str) -> io::Result<()> {
        self.begin(TAG_EVENT, t);
        put_str(&mut self.buf, kind);
        put_str(&mut self.buf, detail);
        self.end()
    }

    /// Writes a [`QPC_ANCHOR_EVENT_KIND`] event binding `qpc` (at `frequency` Hz) to trace
    /// timestamp `t` (ms) so external QPC action marks map onto the trace clock.
    ///
    /// # Errors
    /// The writer failed.
    pub fn qpc_anchor(&mut self, t: u64, qpc: u64, frequency: u64) -> io::Result<()> {
        self.event(t, QPC_ANCHOR_EVENT_KIND, &format!("{qpc}:{frequency}"))
    }

    /// Writes a screenshot reference.
    ///
    /// # Errors
    /// The writer failed.
    pub fn screenshot(&mut self, t: u64, file: &str) -> io::Result<()> {
        self.begin(TAG_SCREENSHOT, t);
        put_str(&mut self.buf, file);
        self.end()
    }

    /// Flushes the underlying writer, so what was written so far survives a crash.
    ///
    /// # Errors
    /// The flush failed.
    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    /// Flushes and returns the writer.
    ///
    /// # Errors
    /// The flush failed.
    pub fn finish(mut self) -> io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}

fn put_pairs(buf: &mut Vec<u8>, pairs: &mut [(u32, u32)]) {
    pairs.sort_unstable_by_key(|h| h.0);
    put_varint(buf, pairs.len() as u64);
    let mut prev = 0u32;
    for &(rva, count) in pairs.iter() {
        put_varint(buf, u64::from(rva - prev));
        put_varint(buf, u64::from(count));
        prev = rva;
    }
}

fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            buf.push(b);
            return;
        }
        buf.push(b | 0x80);
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    let mut end = s.len().min(MAX_STR);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    put_varint(buf, end as u64);
    buf.extend_from_slice(&s.as_bytes()[..end]);
}
