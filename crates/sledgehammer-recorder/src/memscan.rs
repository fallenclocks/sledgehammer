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
use sledgehammer_discover::reflection_live::readable_parts;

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
        self.first_in_range(mem, filter, None)
    }

    /// Scans `mem` for values that pass `filter`, optionally restricted to addresses in
    /// `[lo, hi)` (for fast locality-first scans around a known object or heap cluster).
    ///
    /// # Errors
    /// The filter compares with a previous scan.
    pub fn first_in_range(
        &mut self,
        mem: &dyn Memory,
        filter: Filter,
        range: Option<(u64, u64)>,
    ) -> Result<ScanReport, ScanError> {
        if filter.compares() {
            return Err(ScanError::NeedsBefore);
        }
        self.addrs = Vec::with_capacity(1 << 12);
        self.values = Vec::with_capacity(1 << 12);
        self.started = true;
        let size = self.ty.size();
        let mut report = ScanReport::default();
        let mut buf = vec![0u8; CHUNK];
        let exclude = mem.exclude();
        'regions: for (base, len) in clipped_regions(&mem.regions(), range, size) {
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
                for part in readable_parts(at, &mut buf[..n], |at, out| mem.read(at, out)) {
                    let (at, n) = (at + part.start as u64, part.len());
                    report.bytes_read += n as u64;
                    // The scanner's own buffers hold copies of what it found: never report
                    // them. They move as they grow, so look them up per chunk.
                    let own = [span_of(&buf), span_of(&self.addrs), span_of(&self.values)];
                    let chunk_end = at + n as u64;
                    let check_own = own.iter().any(|&(lo, hi)| at < hi && chunk_end > lo);

                    let chunk = &buf[part];
                    if self.scan_chunk_fast(chunk, at, filter, &own, check_own, &mut report) {
                        if report.capped {
                            break 'regions;
                        }
                        continue;
                    }

                    let mut i = 0usize;
                    while i + size <= n {
                        let v = self.ty.decode(&chunk[i..]);
                        let a = at + i as u64;
                        if filter.keeps(v, v, self.tolerance)
                            && (!check_own || !own.iter().any(|&(lo, hi)| a >= lo && a < hi))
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
        }
        report.candidates = self.addrs.len();
        Ok(report)
    }

    /// Runs multiple independent first scans in a **single** pass over memory, avoiding
    /// repeated full-RAM reads when several HUD stats are visible at once.
    ///
    /// # Errors
    /// Any query uses a filter that compares with a previous scan.
    pub fn first_batch(
        mem: &dyn Memory,
        queries: &[(ValueType, Filter, f64)],
        range: Option<(u64, u64)>,
    ) -> Result<Vec<(Self, ScanReport)>, ScanError> {
        for &(_, filter, _) in queries {
            if filter.compares() {
                return Err(ScanError::NeedsBefore);
            }
        }
        let mut results: Vec<(Self, ScanReport)> = queries
            .iter()
            .map(|&(ty, _, tol)| {
                let mut s = Self::new(ty, tol);
                s.started = true;
                (s, ScanReport::default())
            })
            .collect();
        if results.is_empty() {
            return Ok(results);
        }

        let mut buf = vec![0u8; CHUNK];
        let exclude = mem.exclude();
        let mut own_spans: Vec<(u64, u64)> = Vec::with_capacity(1 + results.len() * 2);
        // Align clipped regions to 1 byte here and align per-scanner inside each chunk so
        // mixed-width queries (e.g. i32 + f64 + u8) stay exact.
        'regions: for (base, len) in clipped_regions(&mem.regions(), range, 1) {
            let mut off = 0usize;
            while off < len {
                if results.iter().all(|(_, r)| r.capped) {
                    break 'regions;
                }
                let n = (len - off).min(CHUNK);
                let at = base + off as u64;
                off += n;
                if exclude
                    .iter()
                    .any(|&(lo, hi)| at < hi && at + n as u64 > lo)
                {
                    continue;
                }
                for part in readable_parts(at, &mut buf[..n], |at, out| mem.read(at, out)) {
                    let (at, n) = (at + part.start as u64, part.len());
                    own_spans.clear();
                    own_spans.push(span_of(&buf));
                    for (s, _) in &results {
                        own_spans.push(span_of(&s.addrs));
                        own_spans.push(span_of(&s.values));
                    }
                    let chunk_end = at + n as u64;
                    let check_own = own_spans.iter().any(|&(lo, hi)| at < hi && chunk_end > lo);

                    let chunk = &buf[part];
                    for ((s, report), &(_, filter, _)) in results.iter_mut().zip(queries) {
                        if report.capped {
                            continue;
                        }
                        report.bytes_read += n as u64;
                        s.scan_chunk(chunk, at, filter, check_own.then_some(&own_spans), report);
                    }
                }
            }
        }
        for (s, report) in &mut results {
            report.candidates = s.addrs.len();
        }
        Ok(results)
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

    /// One query of [`Scanner::first_batch`] over one chunk, which may start between two
    /// aligned values. `own` holds the address ranges never to report, if any are near.
    fn scan_chunk(
        &mut self,
        chunk: &[u8],
        at: u64,
        filter: Filter,
        own: Option<&Vec<(u64, u64)>>,
        report: &mut ScanReport,
    ) {
        let size = self.ty.size();
        let rem = (at as usize) % size;
        let start = if rem == 0 { 0 } else { size - rem };
        if start >= chunk.len() {
            return;
        }
        let slice = &chunk[start..];
        let slice_at = at + start as u64;
        if own.is_none()
            && self.scan_chunk_fast(slice, slice_at, filter, &[(0, 0); 3], false, report)
        {
            return;
        }
        let mut i = 0usize;
        while i + size <= slice.len() {
            let v = self.ty.decode(&slice[i..]);
            let a = slice_at + i as u64;
            if filter.keeps(v, v, self.tolerance)
                && !own.is_some_and(|own| own.iter().any(|&(lo, hi)| a >= lo && a < hi))
            {
                if self.addrs.len() >= MAX_CANDIDATES {
                    report.capped = true;
                    return;
                }
                self.addrs.push(a);
                self.values.push(v);
            }
            i += size;
        }
    }

    /// Tight native-width fast path for the two hot first-scan shapes (`i32` and `f32`
    /// `Exact`/`Range`). Returns `true` when it handled the chunk (whether or not any
    /// candidates matched), or `false` to fall back to the generic decoder loop.
    fn scan_chunk_fast(
        &mut self,
        chunk: &[u8],
        at: u64,
        filter: Filter,
        own: &[(u64, u64); 3],
        check_own: bool,
        report: &mut ScanReport,
    ) -> bool {
        match (self.ty, filter) {
            (ValueType::I32, Filter::Exact(target)) => {
                let Some(want) = exact_i32(target) else {
                    return true;
                };
                let (words, _) = chunk.as_chunks::<4>();
                for (idx, &bytes) in words.iter().enumerate() {
                    if i32::from_le_bytes(bytes) == want {
                        let a = at + (idx * 4) as u64;
                        if !check_own || !own.iter().any(|&(lo, hi)| a >= lo && a < hi) {
                            if self.addrs.len() >= MAX_CANDIDATES {
                                report.capped = true;
                                return true;
                            }
                            self.addrs.push(a);
                            self.values.push(f64::from(want));
                        }
                    }
                }
                true
            }
            (ValueType::I32, Filter::Range(lo, hi)) => {
                let Some((lo_i, hi_i)) = range_i32(lo, hi) else {
                    return true;
                };
                let (words, _) = chunk.as_chunks::<4>();
                for (idx, &bytes) in words.iter().enumerate() {
                    let v = i32::from_le_bytes(bytes);
                    if v >= lo_i && v <= hi_i {
                        let a = at + (idx * 4) as u64;
                        if !check_own || !own.iter().any(|&(lo, hi)| a >= lo && a < hi) {
                            if self.addrs.len() >= MAX_CANDIDATES {
                                report.capped = true;
                                return true;
                            }
                            self.addrs.push(a);
                            self.values.push(f64::from(v));
                        }
                    }
                }
                true
            }
            (ValueType::F32, Filter::Exact(target)) => {
                if target.is_nan() {
                    return true;
                }
                let tol = self.tolerance;
                let (words, _) = chunk.as_chunks::<4>();
                for (idx, &bytes) in words.iter().enumerate() {
                    let v = f64::from(f32::from_le_bytes(bytes));
                    if (v - target).abs() <= tol {
                        let a = at + (idx * 4) as u64;
                        if !check_own || !own.iter().any(|&(lo, hi)| a >= lo && a < hi) {
                            if self.addrs.len() >= MAX_CANDIDATES {
                                report.capped = true;
                                return true;
                            }
                            self.addrs.push(a);
                            self.values.push(v);
                        }
                    }
                }
                true
            }
            (ValueType::F32, Filter::Range(lo, hi)) => {
                if lo.is_nan() || hi.is_nan() || lo > hi {
                    return true;
                }
                let (words, _) = chunk.as_chunks::<4>();
                for (idx, &bytes) in words.iter().enumerate() {
                    let v = f64::from(f32::from_le_bytes(bytes));
                    if v >= lo && v <= hi {
                        let a = at + (idx * 4) as u64;
                        if !check_own || !own.iter().any(|&(lo, hi)| a >= lo && a < hi) {
                            if self.addrs.len() >= MAX_CANDIDATES {
                                report.capped = true;
                                return true;
                            }
                            self.addrs.push(a);
                            self.values.push(v);
                        }
                    }
                }
                true
            }
            _ => false,
        }
    }
}

/// Converts a finite exact integer `f64` into an `i32`, returning `None` if it is
/// fractional, NaN/infinite, or outside `i32::MIN..=i32::MAX`.
fn exact_i32(x: f64) -> Option<i32> {
    if !x.is_finite() || x.fract() != 0.0 {
        return None;
    }
    if x < f64::from(i32::MIN) || x > f64::from(i32::MAX) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    Some(x as i32)
}

/// Computes the inclusive `[lo_i, hi_i]` `i32` subrange of `[lo, hi]`, or `None` if no
/// `i32` lies within `[lo, hi]`.
fn range_i32(lo: f64, hi: f64) -> Option<(i32, i32)> {
    if lo.is_nan() || hi.is_nan() || lo > hi {
        return None;
    }
    let min_f = f64::from(i32::MIN);
    let max_f = f64::from(i32::MAX);
    if hi < min_f || lo > max_f {
        return None;
    }
    let lo_c = lo.ceil().max(min_f);
    let hi_c = hi.floor().min(max_f);
    if lo_c > hi_c {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    Some((lo_c as i32, hi_c as i32))
}

fn clipped_regions(
    regions: &[(u64, usize)],
    range: Option<(u64, u64)>,
    align: usize,
) -> Vec<(u64, usize)> {
    let Some((lo, hi)) = range else {
        return regions.to_vec();
    };
    if lo >= hi {
        return Vec::new();
    }
    let align_u64 = align.max(1) as u64;
    let mut out = Vec::new();
    for &(base, len) in regions {
        let region_end = base.saturating_add(len as u64);
        let mut start = base.max(lo);
        let rem = start % align_u64;
        if rem != 0 {
            start = start.saturating_add(align_u64 - rem);
        }
        let end = region_end.min(hi);
        if start < end {
            if let Ok(span) = usize::try_from(end - start) {
                out.push((start, span));
            }
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_i32_exact_and_range_match_boundary_and_fractional_cases() {
        let mut bytes = Vec::new();
        for v in [i32::MIN, -1, 0, 1, 2, 3, 4, 118, i32::MAX] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        let mem = BufferMemory {
            regions: vec![(0x1000, bytes)],
        };

        let mut s = Scanner::new(ValueType::I32, 0.01);
        let r = s.first(&mem, Filter::Exact(118.0)).unwrap();
        assert_eq!(r.candidates, 1);
        assert_eq!(s.candidates(0, 10)[0].addr, 0x1000 + 7 * 4);

        let r = s.first(&mem, Filter::Exact(1.5)).unwrap();
        assert_eq!(r.candidates, 0);

        let r = s.first(&mem, Filter::Exact(f64::from(i32::MIN))).unwrap();
        assert_eq!(r.candidates, 1);
        assert_eq!(s.candidates(0, 10)[0].addr, 0x1000);

        let r = s.first(&mem, Filter::Exact(f64::from(i32::MAX))).unwrap();
        assert_eq!(r.candidates, 1);
        assert_eq!(s.candidates(0, 10)[0].addr, 0x1000 + 8 * 4);

        let r = s.first(&mem, Filter::Range(1.2, 3.8)).unwrap();
        assert_eq!(r.candidates, 2);
        let vals: Vec<f64> = s.candidates(0, 10).into_iter().map(|c| c.value).collect();
        assert_eq!(vals, vec![2.0, 3.0]);

        let r = s.first(&mem, Filter::Range(1.2, 1.8)).unwrap();
        assert_eq!(r.candidates, 0);
    }

    #[test]
    fn fast_f32_exact_and_range_respect_tolerance_and_skip_nan() {
        let mut bytes = Vec::new();
        for v in [f32::NAN, -5.0f32, 10.0, 10.005, 25.0, f32::INFINITY] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        let mem = BufferMemory {
            regions: vec![(0x2000, bytes)],
        };

        let mut s = Scanner::new(ValueType::F32, 0.01);
        let r = s.first(&mem, Filter::Exact(10.0)).unwrap();
        assert_eq!(r.candidates, 2);

        let r = s.first(&mem, Filter::Range(0.0, 20.0)).unwrap();
        assert_eq!(r.candidates, 2);

        let r = s.first(&mem, Filter::Exact(f64::NAN)).unwrap();
        assert_eq!(r.candidates, 0);
    }

    #[test]
    fn first_in_range_restricts_scan_to_locality_window() {
        let mut reg_a = vec![0u8; 4096];
        let mut reg_b = vec![0u8; 4096];
        reg_a[0x40..0x44].copy_from_slice(&77i32.to_le_bytes());
        reg_b[0x80..0x84].copy_from_slice(&77i32.to_le_bytes());
        let mem = BufferMemory {
            regions: vec![(0x10_0000, reg_a), (0x50_0000, reg_b)],
        };

        let mut s = Scanner::new(ValueType::I32, 0.01);
        let r = s
            .first_in_range(&mem, Filter::Exact(77.0), Some((0x50_0000, 0x50_0400)))
            .unwrap();
        assert_eq!(r.candidates, 1);
        assert_eq!(r.bytes_read, 0x400);
        assert_eq!(s.candidates(0, 4)[0].addr, 0x50_0080);
    }

    #[test]
    fn first_batch_scans_multiple_types_in_one_memory_pass() {
        use std::cell::Cell;

        struct CountingMemory {
            inner: BufferMemory,
            reads: Cell<usize>,
        }
        impl Memory for CountingMemory {
            fn regions(&self) -> Vec<(u64, usize)> {
                self.inner.regions()
            }
            fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
                self.reads.set(self.reads.get() + 1);
                self.inner.read(addr, buf)
            }
        }

        let mut bytes = vec![0u8; 256];
        bytes[0x10..0x14].copy_from_slice(&100.0f32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&30i32.to_le_bytes());
        bytes[0x40..0x44].copy_from_slice(&4250i32.to_le_bytes());
        let mem = CountingMemory {
            inner: BufferMemory {
                regions: vec![(0x20_0000, bytes)],
            },
            reads: Cell::new(0),
        };

        let out = Scanner::first_batch(
            &mem,
            &[
                (ValueType::F32, Filter::Exact(100.0), 0.01),
                (ValueType::I32, Filter::Exact(30.0), 0.0),
                (ValueType::I32, Filter::Range(4000.0, 4500.0), 0.0),
            ],
            None,
        )
        .unwrap();
        // Three distinct queries, ONE memory read.
        assert_eq!(mem.reads.get(), 1);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].0.candidates(0, 4)[0].addr, 0x20_0010);
        assert_eq!(out[1].0.candidates(0, 4)[0].addr, 0x20_0024);
        assert_eq!(out[2].0.candidates(0, 4)[0].addr, 0x20_0040);
    }

    #[test]
    fn a_page_that_went_away_hides_only_itself_from_a_first_scan() {
        // The game freed one page between the listing and the read.
        struct Holed {
            inner: BufferMemory,
            gone: u64,
        }
        impl Memory for Holed {
            fn regions(&self) -> Vec<(u64, usize)> {
                self.inner.regions()
            }
            fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
                (addr >= self.gone + 0x1000 || addr + buf.len() as u64 <= self.gone)
                    && self.inner.read(addr, buf)
            }
        }

        let mut bytes = vec![0u8; CHUNK + 0x3000];
        let places = [0x0u64, 0x4FFC, 0x5010, 0x6000, 0xF_F000, 0x10_1000];
        for at in places {
            let at = usize::try_from(at).unwrap();
            bytes[at..at + 4].copy_from_slice(&118i32.to_le_bytes());
        }
        let base = 0x20_0000u64;
        let mem = Holed {
            inner: BufferMemory {
                regions: vec![(base, bytes)],
            },
            gone: base + 0x5000,
        };
        let want: Vec<u64> = [0x0u64, 0x4FFC, 0x6000, 0xF_F000, 0x10_1000]
            .iter()
            .map(|at| base + at)
            .collect();
        let found =
            |s: &Scanner| -> Vec<u64> { s.candidates(0, 10).iter().map(|c| c.addr).collect() };

        let mut one = Scanner::new(ValueType::I32, 0.0);
        let report = one.first(&mem, Filter::Exact(118.0)).unwrap();
        assert_eq!(found(&one), want);
        assert_eq!(report.bytes_read, (CHUNK + 0x2000) as u64);

        // The generic loop, and a start that is not on a page boundary.
        let mut range = Scanner::new(ValueType::I64, 0.0);
        range
            .first_in_range(
                &mem,
                Filter::Exact(118.0),
                Some((base + 0x10, base + 0x7000)),
            )
            .unwrap();
        assert_eq!(found(&range), vec![base + 0x6000]);

        let batch = Scanner::first_batch(
            &mem,
            &[
                (ValueType::I32, Filter::Exact(118.0), 0.0),
                (ValueType::I16, Filter::Exact(118.0), 0.0),
            ],
            None,
        )
        .unwrap();
        for (s, report) in &batch {
            assert_eq!(found(s), want);
            assert_eq!(report.bytes_read, (CHUNK + 0x2000) as u64);
        }
    }
}
