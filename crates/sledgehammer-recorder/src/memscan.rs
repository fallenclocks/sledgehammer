//! Finding a value in memory by how it changes, the way cheat tools do.
//!
//! To find where the game keeps the player's ammo: scan for the number shown on screen,
//! fire once, keep only the addresses that now hold one less, and repeat until a few
//! remain. A hardware watchpoint on what is left then names the function that writes
//! it (see the live link). For a value the screen does not show (health as a float), a
//! first scan for a range, then `decreased` after taking damage, gets there too.
//!
//! The scanner is platform-neutral: it reads through a [`Memory`], which the live link
//! implements over the game process and tests implement over a buffer.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Most candidates kept. A first scan that finds more stops there and says so: scan
/// for a rarer value or a narrower range.
pub const MAX_CANDIDATES: usize = 4_000_000;
/// Bytes read at a time.
pub const CHUNK: usize = 1 << 20;

/// What a value is stored as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    /// Unsigned byte.
    U8,
    /// Signed 16-bit.
    I16,
    /// Signed 32-bit.
    I32,
    /// Signed 64-bit.
    I64,
    /// 32-bit float.
    F32,
    /// 64-bit float.
    F64,
}

impl ValueType {
    /// Size in bytes, which is also the alignment scanned.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }

    /// Reads a value from the start of `b` (at least [`ValueType::size`] bytes).
    #[must_use]
    pub fn decode(self, b: &[u8]) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        match self {
            Self::U8 => f64::from(b[0]),
            Self::I16 => f64::from(i16::from_le_bytes([b[0], b[1]])),
            Self::I32 => f64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            Self::I64 => i64::from_le_bytes(b[..8].try_into().unwrap_or_default()) as f64,
            Self::F32 => f64::from(f32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            Self::F64 => f64::from_le_bytes(b[..8].try_into().unwrap_or_default()),
        }
    }

    const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

/// A condition on one value: `now` is what it holds, `before` what it held at the last
/// scan.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op", content = "value")]
pub enum Filter {
    /// Equal (floats: within the tolerance given to the scan).
    Exact(f64),
    /// Between the two, inclusive.
    Range(f64, f64),
    /// Anything (first scan only: keeps every aligned value; needs a small region set).
    Any,
    /// Different from before.
    Changed,
    /// The same as before.
    Unchanged,
    /// Larger than before.
    Increased,
    /// Smaller than before.
    Decreased,
    /// Larger than before by this much.
    IncreasedBy(f64),
    /// Smaller than before by this much.
    DecreasedBy(f64),
}

impl Filter {
    /// `true` when the filter needs the value from the last scan.
    #[must_use]
    pub const fn compares(self) -> bool {
        !matches!(self, Self::Exact(_) | Self::Range(..) | Self::Any)
    }

    fn keeps(self, now: f64, before: f64, tol: f64) -> bool {
        if now.is_nan() {
            return false;
        }
        let near = |a: f64, b: f64| (a - b).abs() <= tol;
        match self {
            Self::Exact(x) => near(now, x),
            Self::Range(lo, hi) => now >= lo && now <= hi,
            Self::Any => true,
            Self::Changed => !near(now, before),
            Self::Unchanged => near(now, before),
            Self::Increased => now > before + tol,
            Self::Decreased => now < before - tol,
            Self::IncreasedBy(d) => near(now - before, d),
            Self::DecreasedBy(d) => near(before - now, d),
        }
    }
}

/// Readable memory: the game process, or a buffer in tests.
pub trait Memory {
    /// Writable data regions worth scanning, `(base, len)`, in address order.
    fn regions(&self) -> Vec<(u64, usize)>;
    /// Reads `buf.len()` bytes at `addr`; `false` when any of it cannot be read.
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool;
    /// Address ranges never to report (the scanner's own buffers, its stack).
    fn exclude(&self) -> Vec<(u64, u64)> {
        Vec::new()
    }
}

/// A scan could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// `next` before any `first`.
    NoScan,
    /// A filter that compares with the last scan, used on the first one.
    NeedsBefore,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoScan => f.write_str("no scan yet: start with a first scan"),
            Self::NeedsBefore => f.write_str(
                "changed/unchanged/increased/decreased compare with a previous scan; start with exact, range or any",
            ),
        }
    }
}

impl std::error::Error for ScanError {}

/// What a scan did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Candidates left.
    pub candidates: usize,
    /// Bytes read.
    pub bytes_read: u64,
    /// `true` when the first scan stopped at [`MAX_CANDIDATES`]: the rest of memory was
    /// not looked at.
    pub capped: bool,
    /// Candidates dropped because their memory went away.
    pub unreadable: usize,
}

/// One candidate address and the value it held at the last scan.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// Address in the process.
    pub addr: u64,
    /// Value at the last scan.
    pub value: f64,
}

/// A scan in progress: the type, the tolerance and what is left.
#[derive(Debug)]
pub struct Scanner {
    ty: ValueType,
    tolerance: f64,
    addrs: Vec<u64>,
    values: Vec<f64>,
    started: bool,
}

impl Scanner {
    /// A scanner for `ty`. `tolerance` is how close two floats must be to count as
    /// equal (ignored for integers, which compare exactly).
    #[must_use]
    pub fn new(ty: ValueType, tolerance: f64) -> Self {
        Self {
            ty,
            tolerance: if ty.is_float() { tolerance.abs() } else { 0.0 },
            addrs: Vec::new(),
            values: Vec::new(),
            started: false,
        }
    }

    /// The type scanned for.
    #[must_use]
    pub const fn value_type(&self) -> ValueType {
        self.ty
    }

    /// Candidates left.
    #[must_use]
    pub fn len(&self) -> usize {
        self.addrs.len()
    }

    /// `true` when nothing is left.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    /// Up to `limit` candidates from `offset`.
    #[must_use]
    pub fn candidates(&self, offset: usize, limit: usize) -> Vec<Candidate> {
        self.addrs
            .iter()
            .zip(&self.values)
            .skip(offset)
            .take(limit)
            .map(|(&addr, &value)| Candidate { addr, value })
            .collect()
    }

    /// Scans every region of `mem` for values that pass `filter` (exact, range or any).
    ///
    /// # Errors
    /// The filter compares with a previous scan.
    pub fn first(&mut self, mem: &dyn Memory, filter: Filter) -> Result<ScanReport, ScanError> {
        if filter.compares() {
            return Err(ScanError::NeedsBefore);
        }
        self.addrs = Vec::with_capacity(1 << 16);
        self.values = Vec::with_capacity(1 << 16);
        self.started = true;
        let size = self.ty.size();
        let mut report = ScanReport::default();
        let mut buf = vec![0u8; CHUNK];
        let exclude = mem.exclude();
        'regions: for (base, len) in mem.regions() {
            let mut off = 0usize;
            while off < len {
                let n = (len - off).min(CHUNK);
                let at = base + off as u64;
                off += n;
                if exclude
                    .iter()
                    .any(|&(lo, hi)| at < hi && at + n as u64 > lo)
                {
                    continue;
                }
                if !mem.read(at, &mut buf[..n]) {
                    continue;
                }
                report.bytes_read += n as u64;
                // The scanner's own buffers hold copies of what it found: never report
                // them. They move as they grow, so look them up per chunk.
                let own = [span_of(&buf), span_of(&self.addrs), span_of(&self.values)];
                let mut i = 0usize;
                while i + size <= n {
                    let v = self.ty.decode(&buf[i..]);
                    let a = at + i as u64;
                    if filter.keeps(v, v, self.tolerance)
                        && !own.iter().any(|&(lo, hi)| a >= lo && a < hi)
                    {
                        if self.addrs.len() >= MAX_CANDIDATES {
                            report.capped = true;
                            break 'regions;
                        }
                        self.addrs.push(a);
                        self.values.push(v);
                    }
                    i += size;
                }
            }
        }
        report.candidates = self.addrs.len();
        Ok(report)
    }

    /// Re-reads every candidate and keeps those that pass `filter`.
    ///
    /// # Errors
    /// No first scan yet.
    pub fn next(&mut self, mem: &dyn Memory, filter: Filter) -> Result<ScanReport, ScanError> {
        if !self.started {
            return Err(ScanError::NoScan);
        }
        let size = self.ty.size();
        let mut report = ScanReport::default();
        let (mut keep_a, mut keep_v) = (Vec::new(), Vec::new());
        // Candidates are in address order: read each run of nearby ones in one go.
        let mut buf = vec![0u8; 64 * 1024];
        let mut i = 0usize;
        while i < self.addrs.len() {
            let start = self.addrs[i];
            let mut j = i;
            while j + 1 < self.addrs.len()
                && self.addrs[j + 1] + size as u64 - start <= buf.len() as u64
            {
                j += 1;
            }
            let span = usize::try_from(self.addrs[j] + size as u64 - start).unwrap_or(0);
            if mem.read(start, &mut buf[..span]) {
                report.bytes_read += span as u64;
                for k in i..=j {
                    let o = usize::try_from(self.addrs[k] - start).unwrap_or(0);
                    let now = self.ty.decode(&buf[o..]);
                    if filter.keeps(now, self.values[k], self.tolerance) {
                        keep_a.push(self.addrs[k]);
                        keep_v.push(now);
                    }
                }
            } else {
                // Part of the run went away: try each one alone.
                for k in i..=j {
                    let mut one = [0u8; 8];
                    if mem.read(self.addrs[k], &mut one[..size]) {
                        let now = self.ty.decode(&one);
                        if filter.keeps(now, self.values[k], self.tolerance) {
                            keep_a.push(self.addrs[k]);
                            keep_v.push(now);
                        }
                    } else {
                        report.unreadable += 1;
                    }
                }
            }
            i = j + 1;
        }
        self.addrs = keep_a;
        self.values = keep_v;
        report.candidates = self.addrs.len();
        Ok(report)
    }
}

fn span_of<T>(v: &Vec<T>) -> (u64, u64) {
    let lo = v.as_ptr() as u64;
    (lo, lo + (v.capacity() * std::mem::size_of::<T>()) as u64)
}

/// Memory backed by buffers at chosen addresses, for tests and examples.
#[derive(Debug, Default)]
pub struct BufferMemory {
    /// `(base, bytes)` regions in address order.
    pub regions: Vec<(u64, Vec<u8>)>,
}

impl Memory for BufferMemory {
    fn regions(&self) -> Vec<(u64, usize)> {
        self.regions.iter().map(|(b, v)| (*b, v.len())).collect()
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        for (base, bytes) in &self.regions {
            if addr >= *base {
                let o = usize::try_from(addr - base).unwrap_or(usize::MAX);
                if let Some(src) = o.checked_add(buf.len()).and_then(|e| bytes.get(o..e)) {
                    buf.copy_from_slice(src);
                    return true;
                }
            }
        }
        false
    }
}
