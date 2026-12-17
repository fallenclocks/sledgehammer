// Ported from fable-ext: crates/fablex-stage/src/crash_protocol.rs @ fb986d3
// The shared-memory protocol, the log ring and the bundle packer. Changed from the
// source: FX codes became `CrashStatus` plus a framework-supplied label, `mod_id`
// became `owner`, and the four fable-ext snapshots became named snapshot slots.

//! The shared-memory block exchanged between the host process and the watcher.
//!
//! # Crash-path rules
//!
//! Everything reachable from an exception filter ([`CrashSharedMemory::record_attribution`],
//! [`CrashSharedMemory::push_log_line`], [`CrashSharedMemory::clear_attribution_for_thread`],
//! [`CrashSharedMemory::attribution_matches`]) is allocation-free, lock-free and takes
//! `&self`: the heap may be corrupt, another thread may hold the allocator lock, and
//! several threads may touch the mapping at once. Every byte of [`CrashSharedMemory`] is
//! therefore an atomic, so concurrent writers never form `&mut` aliases.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::CrashStatus;

/// Maximum number of recent log lines kept in the ring buffer.
pub const RING_BUFFER_CAPACITY: usize = 250;

/// Maximum UTF-8 byte length stored in one ring buffer slot.
pub const RING_SLOT_BYTES: usize = 512;

/// Number of named snapshot slots a framework can fill (load order, environment, ...).
pub const SNAPSHOT_SLOTS: usize = 4;

/// Bytes reserved for each snapshot's contents.
///
/// Compact JSON of a few thousand entries fits; past that, [`fit_json_array`] keeps the
/// JSON valid and records how many entries were left out.
pub const SNAPSHOT_BYTES: usize = 65_536;

/// Longest snapshot file name, in bytes.
pub const SNAPSHOT_NAME_BYTES: usize = 64;

/// Bytes kept for the owner and site names of an attribution.
pub const ATTRIBUTION_NAME_BYTES: usize = 128;

/// Bytes kept for a status label.
pub const STATUS_LABEL_BYTES: usize = 32;

/// Ring-slot `seq` value while a writer owns the slot.
const SLOT_BUSY: u32 = u32::MAX;

/// Identifies an initialised [`CrashSharedMemory`] of this layout (`SHCRWT01`). The
/// watcher refuses a mapping with another value, so a host and watcher built from
/// different Sledgehammer versions never misread each other.
pub const CRASH_SHM_MAGIC: u64 = 0x5348_4352_5754_3031;

/// [`CrashSharedMemory::watcher_state`]: no handshake yet.
pub const WATCHER_STATE_PENDING: u32 = 0;
/// [`CrashSharedMemory::watcher_state`]: the watcher mapped the block and waits for a crash.
pub const WATCHER_STATE_READY: u32 = 1;
/// [`CrashSharedMemory::watcher_state`]: the watcher never finished its handshake or exited.
/// The crash filter does not signal it or wait for it.
pub const WATCHER_STATE_DEAD: u32 = 2;

/// File names inside a crash report that a snapshot may not use.
const RESERVED_NAMES: [&str; 3] = ["crash.dmp", "attribution.json", "recent_logs.jsonl"];

/// The attribution written to `attribution.json` in a crash report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashAttribution {
    /// What kind of fault this was.
    pub status: CrashStatus,
    /// The framework's label for `status` (see `Config::status_label`).
    pub code: String,
    /// Who owns the faulting code, as the framework or its attributor named it.
    pub owner: String,
    /// Which callback faulted (`"unhandled"` outside a guarded call).
    pub site: String,
    /// Hexadecimal exception code, such as `"0xC0000005"`.
    pub exception_code: String,
    /// Hexadecimal faulting instruction address.
    pub exception_address: String,
    /// The OS thread that faulted.
    pub thread_id: u32,
}

impl CrashAttribution {
    /// The attribution as the JSON object written to `attribution.json`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "status": self.status.as_str(),
            "code": self.code,
            "owner": self.owner,
            "site": self.site,
            "exception_code": self.exception_code,
            "exception_address": self.exception_address,
            "thread_id": self.thread_id,
        })
    }
}

/// Everything the watcher copies out of shared memory for a crash report.
#[derive(Debug, Clone)]
pub struct CrashBundleData {
    /// The fault and who it is attributed to.
    pub attribution: CrashAttribution,
    /// Named snapshots, `(file name, contents)`, in slot order. Empty slots are left out.
    pub snapshots: Vec<(String, String)>,
    /// Recent log lines, oldest first (at most [`RING_BUFFER_CAPACITY`]).
    pub recent_logs: Vec<String>,
}

/// One fixed-size entry of the lock-free log ring.
///
/// Seqlock protocol: a writer claims the slot by swapping `seq` to a busy marker with a
/// CAS (so two writers that wrap onto the same slot are serialised), writes `data` and
/// `len`, then publishes the final `seq`. A reader accepts a slot only when it sees the
/// same non-zero `seq` before and after copying the bytes.
#[repr(C)]
#[derive(Debug)]
pub struct LogRingSlot {
    /// Sequence number, published after the bytes (`0` = empty).
    pub seq: AtomicU32,
    /// Valid byte count within `data`.
    pub len: AtomicU32,
    /// UTF-8 bytes of the line, without a trailing newline.
    pub data: [AtomicU8; RING_SLOT_BYTES],
}

/// A named snapshot the framework keeps current, written into the report as a file.
#[repr(C)]
#[derive(Debug)]
pub struct SnapshotSlot {
    /// Length of `name` (`0` = unused slot).
    pub name_len: AtomicU32,
    /// File name inside the report, such as `load_order.json`.
    pub name: [AtomicU8; SNAPSHOT_NAME_BYTES],
    /// Length of `data`.
    pub data_len: AtomicU32,
    /// UTF-8 contents.
    pub data: [AtomicU8; SNAPSHOT_BYTES],
}

/// Why [`CrashSharedMemory::set_snapshot`] refused a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    /// The slot index is not below [`SNAPSHOT_SLOTS`].
    NoSuchSlot,
    /// The name is empty, too long, not a plain file name, or one the report reserves.
    BadName,
    /// The contents are longer than [`SNAPSHOT_BYTES`]. Use [`fit_json_array`] for lists.
    TooLarge,
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoSuchSlot => "no such snapshot slot",
            Self::BadName => {
                "snapshot name must be a plain file name that the report does not reserve"
            }
            Self::TooLarge => "snapshot is larger than its slot",
        })
    }
}

impl std::error::Error for SnapshotError {}

/// The shared-memory block between the host process and the watcher.
///
/// All fields are atomics (`AtomicU8` has the layout of `u8`), so the block can be shared
/// by reference between threads and across the process boundary. Both sides must be
/// built from the same Sledgehammer version; [`CRASH_SHM_MAGIC`] checks that.
#[repr(C)]
#[derive(Debug)]
pub struct CrashSharedMemory {
    /// Must equal [`CRASH_SHM_MAGIC`].
    pub magic: AtomicU64,
    /// `1` while a guarded call's fault is live (attributed and not yet cleared).
    pub fault_recorded: AtomicU32,
    /// The faulting thread.
    pub faulting_thread_id: AtomicU32,
    /// Raw exception code, such as `0xC0000005`.
    pub exception_code: AtomicU32,
    /// Watcher handshake state (`WATCHER_STATE_*`). The watcher sets READY.
    pub watcher_state: AtomicU32,
    /// Faulting instruction address.
    pub exception_address: AtomicU64,
    /// Address of `EXCEPTION_POINTERS` in the host process (`ClientPointers = TRUE`).
    pub exception_pointers_addr: AtomicU64,
    /// Monotonic write sequence into [`Self::logs`].
    pub ring_write_seq: AtomicU32,
    /// The [`CrashStatus`] of the last recorded fault.
    pub status: AtomicU32,
    /// Length of [`Self::owner`].
    pub owner_len: AtomicU32,
    /// Owner name bytes.
    pub owner: [AtomicU8; ATTRIBUTION_NAME_BYTES],
    /// Length of [`Self::site`].
    pub site_len: AtomicU32,
    /// Callback site bytes.
    pub site: [AtomicU8; ATTRIBUTION_NAME_BYTES],
    /// Length of [`Self::code`].
    pub code_len: AtomicU32,
    /// The framework's label for [`Self::status`].
    pub code: [AtomicU8; STATUS_LABEL_BYTES],
    /// Named snapshots.
    pub snapshots: [SnapshotSlot; SNAPSHOT_SLOTS],
    /// Lock-free ring of recent log lines.
    pub logs: [LogRingSlot; RING_BUFFER_CAPACITY],
}

impl CrashSharedMemory {
    /// Allocates an initialised block on the heap. The block is about 390 KB, too large
    /// for a test thread's stack, so there is no by-value constructor.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn new_boxed() -> Box<Self> {
        let layout = std::alloc::Layout::new::<Self>();
        // SAFETY: `CrashSharedMemory` is `#[repr(C)]` and made only of atomics, for
        // which all-zero bytes are a valid value.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout).cast::<Self>() };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        // SAFETY: `ptr` was allocated above with the layout of `Self` and is initialised.
        let boxed = unsafe { Box::from_raw(ptr) };
        boxed.init_in_place();
        boxed
    }

    /// Initialises a zeroed block (a fresh mapping) in place.
    pub fn init_in_place(&self) {
        // Hide the block from the watcher while the header is rewritten.
        self.magic.store(0, Ordering::Release);
        self.fault_recorded.store(0, Ordering::Relaxed);
        self.faulting_thread_id.store(0, Ordering::Relaxed);
        self.exception_code.store(0, Ordering::Relaxed);
        self.watcher_state
            .store(WATCHER_STATE_PENDING, Ordering::Relaxed);
        self.exception_address.store(0, Ordering::Relaxed);
        self.exception_pointers_addr.store(0, Ordering::Relaxed);
        self.ring_write_seq.store(0, Ordering::Relaxed);
        self.status
            .store(CrashStatus::None as u32, Ordering::Relaxed);
        for slot in &self.logs {
            slot.seq.store(0, Ordering::Relaxed);
            slot.len.store(0, Ordering::Relaxed);
        }
        for slot in &self.snapshots {
            slot.name_len.store(0, Ordering::Relaxed);
            slot.data_len.store(0, Ordering::Relaxed);
        }
        write_fixed(&self.owner, &self.owner_len, "");
        write_fixed(&self.site, &self.site_len, "");
        write_fixed(&self.code, &self.code_len, "");
        self.magic.store(CRASH_SHM_MAGIC, Ordering::Release);
    }

    /// Appends one log line to the ring buffer.
    ///
    /// Allocation-free and lock-free; safe from any thread and from crash filters.
    /// Lines longer than [`RING_SLOT_BYTES`] are cut at a UTF-8 character boundary.
    pub fn push_log_line(&self, line: &str) {
        let mut seq = self
            .ring_write_seq
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        while seq == 0 || seq == SLOT_BUSY {
            // `0` (empty) and `SLOT_BUSY` are reserved; skip them on u32 wrap-around.
            seq = self
                .ring_write_seq
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
        }
        let idx = (seq.wrapping_sub(1) as usize) % RING_BUFFER_CAPACITY;
        let slot = &self.logs[idx];
        let bytes = truncate_utf8(line.trim(), RING_SLOT_BYTES).as_bytes();

        // Claim the slot: two writers can land on the same slot after a wrap-around, so a
        // plain "mark busy" is not enough. Spin briefly, then drop the line rather than
        // block (this runs on crash paths).
        let mut claimed = false;
        for _ in 0..64 {
            let cur = slot.seq.load(Ordering::Acquire);
            if cur != SLOT_BUSY
                && slot
                    .seq
                    .compare_exchange(cur, SLOT_BUSY, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                claimed = true;
                break;
            }
            std::hint::spin_loop();
        }
        if !claimed {
            return;
        }
        fence(Ordering::Release);
        for (dst, &b) in slot.data.iter().zip(bytes) {
            dst.store(b, Ordering::Relaxed);
        }
        slot.len.store(bytes.len() as u32, Ordering::Relaxed);
        slot.seq.store(seq, Ordering::Release);
    }

    /// Reads up to [`RING_BUFFER_CAPACITY`] complete lines, oldest first.
    ///
    /// Allocates; call it from the watcher or normal code, never from a crash filter.
    #[must_use]
    pub fn read_recent_logs(&self) -> Vec<String> {
        let mut collected: Vec<(u32, String)> = Vec::with_capacity(RING_BUFFER_CAPACITY);
        let mut buf = [0u8; RING_SLOT_BYTES];
        for slot in &self.logs {
            let before = slot.seq.load(Ordering::Acquire);
            if before == 0 || before == SLOT_BUSY {
                continue;
            }
            let len = (slot.len.load(Ordering::Relaxed) as usize).min(RING_SLOT_BYTES);
            for (dst, src) in buf.iter_mut().zip(&slot.data[..len]) {
                *dst = src.load(Ordering::Relaxed);
            }
            fence(Ordering::Acquire);
            if len == 0 || slot.seq.load(Ordering::Relaxed) != before {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(&buf[..len]) {
                collected.push((before, s.to_string()));
            }
        }
        collected.sort_by_key(|(seq, _)| *seq);
        collected.into_iter().map(|(_, s)| s).collect()
    }

    /// Stores a named snapshot in `slot`, replacing what was there.
    ///
    /// `name` becomes a file in the crash report, so it must be a plain file name such as
    /// `load_order.json`: ASCII letters, digits, `.`, `_` and `-`, not starting with `.`.
    /// Not for crash paths: call it from normal code whenever the data changes.
    ///
    /// # Errors
    ///
    /// [`SnapshotError`] when the slot, name or size is out of bounds.
    pub fn set_snapshot(
        &self,
        slot: usize,
        name: &str,
        contents: &str,
    ) -> Result<(), SnapshotError> {
        let slot = self.snapshots.get(slot).ok_or(SnapshotError::NoSuchSlot)?;
        if !is_snapshot_name(name) {
            return Err(SnapshotError::BadName);
        }
        if contents.len() > SNAPSHOT_BYTES {
            return Err(SnapshotError::TooLarge);
        }
        // Hide the slot while it changes; the watcher skips a slot with no name.
        slot.name_len.store(0, Ordering::Release);
        write_fixed(&slot.data, &slot.data_len, contents);
        write_fixed(&slot.name, &slot.name_len, name);
        Ok(())
    }

    /// Records a fault's attribution. Allocation-free: the log line is built on the stack.
    #[allow(clippy::too_many_arguments)]
    pub fn record_attribution(
        &self,
        owner: &str,
        site: &str,
        status: CrashStatus,
        code: &str,
        exception_code: u32,
        exception_address: u64,
        thread_id: u32,
        exception_pointers_addr: u64,
    ) {
        // Hide the previous attribution while the new one is written.
        self.fault_recorded.store(0, Ordering::Release);
        write_fixed(&self.owner, &self.owner_len, owner);
        write_fixed(&self.site, &self.site_len, site);
        write_fixed(&self.code, &self.code_len, code);
        self.status.store(status as u32, Ordering::Release);
        self.exception_code.store(exception_code, Ordering::Release);
        self.exception_address
            .store(exception_address, Ordering::Release);
        self.faulting_thread_id.store(thread_id, Ordering::Release);
        self.exception_pointers_addr
            .store(exception_pointers_addr, Ordering::Release);
        self.fault_recorded.store(1, Ordering::Release);

        let mut line = StackLine::new();
        let _ = line.write_str("{\"status\":");
        line.json_str(status.as_str());
        let _ = line.write_str(",\"code\":");
        line.json_str(code);
        let _ = line.write_str(",\"owner\":");
        line.json_str(owner);
        let _ = line.write_str(",\"site\":");
        line.json_str(site);
        let _ = write!(
            line,
            ",\"exception_code\":\"0x{exception_code:08X}\",\"exception_address\":\"0x{exception_address:016X}\",\"thread_id\":{thread_id}}}"
        );
        self.push_log_line(line.as_str());
    }

    /// `true` when a live attribution matches this exception on this thread.
    ///
    /// Tells "a guarded call faulted and nothing caught it" apart from "an earlier fault
    /// was handled by the game and this is an unrelated crash".
    #[must_use]
    pub fn attribution_matches(&self, thread_id: u32, exception_code: u32, address: u64) -> bool {
        self.fault_recorded.load(Ordering::Acquire) == 1
            && self.faulting_thread_id.load(Ordering::Acquire) == thread_id
            && self.exception_code.load(Ordering::Acquire) == exception_code
            && self.exception_address.load(Ordering::Acquire) == address
    }

    /// Clears a live attribution recorded on `thread_id`, logging it with `code` (the
    /// framework's label for [`CrashStatus::AttributionCleared`]).
    ///
    /// Called when a guarded call returns or is unwound by an outer handler, so a fault
    /// the game recovered from is never blamed for a later, unrelated crash. Returns
    /// `true` if an attribution was cleared. Allocation-free.
    pub fn clear_attribution_for_thread(&self, thread_id: u32, code: &str) -> bool {
        if self.fault_recorded.load(Ordering::Acquire) != 1
            || self.faulting_thread_id.load(Ordering::Acquire) != thread_id
        {
            return false;
        }
        if self
            .fault_recorded
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.exception_pointers_addr.store(0, Ordering::Release);
        let mut line = StackLine::new();
        let _ = line.write_str("{\"status\":");
        line.json_str(CrashStatus::AttributionCleared.as_str());
        let _ = line.write_str(",\"code\":");
        line.json_str(code);
        let _ = write!(
            line,
            ",\"msg\":\"a guarded fault was handled outside its owner; attribution cleared\",\"thread_id\":{thread_id}}}"
        );
        self.push_log_line(line.as_str());
        true
    }

    /// Copies the block into a [`CrashBundleData`] (allocates; watcher side only).
    #[must_use]
    pub fn to_bundle_data(&self) -> CrashBundleData {
        let status = CrashStatus::from_u32(self.status.load(Ordering::Acquire));
        let exc_code = self.exception_code.load(Ordering::Acquire);
        let exc_addr = self.exception_address.load(Ordering::Acquire);
        let attribution = CrashAttribution {
            status,
            code: read_fixed(&self.code, &self.code_len, status.as_str()),
            owner: read_fixed(&self.owner, &self.owner_len, "unknown"),
            site: read_fixed(&self.site, &self.site_len, "unknown"),
            exception_code: format!("0x{exc_code:08X}"),
            exception_address: format!("0x{exc_addr:016X}"),
            thread_id: self.faulting_thread_id.load(Ordering::Acquire),
        };

        let snapshots = self
            .snapshots
            .iter()
            .filter_map(|slot| {
                let name = read_fixed(&slot.name, &slot.name_len, "");
                is_snapshot_name(&name).then(|| (name, read_fixed(&slot.data, &slot.data_len, "")))
            })
            .collect();

        CrashBundleData {
            attribution,
            snapshots,
            recent_logs: self.read_recent_logs(),
        }
    }
}

/// `true` for a plain file name a snapshot may use inside the report.
fn is_snapshot_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= SNAPSHOT_NAME_BYTES
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !RESERVED_NAMES.contains(&name)
}

/// Fixed-size line buffer on the stack, for crash paths (never allocates).
struct StackLine {
    buf: [u8; RING_SLOT_BYTES],
    len: usize,
}

impl StackLine {
    const fn new() -> Self {
        Self {
            buf: [0; RING_SLOT_BYTES],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // `write_str` only ever appends whole UTF-8 characters.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    /// Appends `s` as a quoted JSON string, escaping quotes, backslashes and controls.
    fn json_str(&mut self, s: &str) {
        let _ = self.write_char('"');
        for c in s.chars() {
            let _ = match c {
                '"' => self.write_str("\\\""),
                '\\' => self.write_str("\\\\"),
                c if (c as u32) < 0x20 => write!(self, "\\u{:04x}", c as u32),
                c => self.write_char(c),
            };
        }
        let _ = self.write_char('"');
    }
}

impl std::fmt::Write for StackLine {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = RING_SLOT_BYTES - self.len;
        let piece = truncate_utf8(s, room);
        self.buf[self.len..self.len + piece.len()].copy_from_slice(piece.as_bytes());
        self.len += piece.len();
        if piece.len() == s.len() {
            Ok(())
        } else {
            Err(std::fmt::Error)
        }
    }
}

/// Serialises `items` as a compact JSON array of at most `max_bytes` bytes.
///
/// When everything does not fit, it keeps as many leading items as fit and ends the array
/// with `{"truncated":true,"total":N,"shown":K}`, so the snapshot stays valid JSON and
/// still says how many entries there were. Cutting a string at a byte limit instead would
/// leave invalid JSON that crash tools cannot read.
#[must_use]
pub fn fit_json_array(items: &[serde_json::Value], max_bytes: usize) -> String {
    let encoded: Vec<String> = items
        .iter()
        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "null".to_owned()))
        .collect();
    let full = 2 + encoded.iter().map(String::len).sum::<usize>() + encoded.len().saturating_sub(1);
    if full <= max_bytes {
        return format!("[{}]", encoded.join(","));
    }
    let total = encoded.len();
    // Reserve room for the marker with the largest `shown` it could carry.
    let marker_room = format!(r#",{{"truncated":true,"total":{total},"shown":{total}}}"#).len();
    let mut out = String::from("[");
    let mut shown = 0usize;
    for item in &encoded {
        let sep = usize::from(shown > 0);
        if out.len() + sep + item.len() + marker_room + 1 > max_bytes {
            break;
        }
        if sep == 1 {
            out.push(',');
        }
        out.push_str(item);
        shown += 1;
    }
    if shown > 0 {
        out.push(',');
    }
    let _ = write!(
        out,
        r#"{{"truncated":true,"total":{total},"shown":{shown}}}]"#
    );
    if out.len() > max_bytes {
        return "[]".to_owned();
    }
    out
}

/// The longest prefix of `s` that fits in `max` bytes without splitting a character.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn write_fixed(dst: &[AtomicU8], len_atomic: &AtomicU32, value: &str) {
    let bytes = truncate_utf8(value, dst.len()).as_bytes();
    len_atomic.store(0, Ordering::Release);
    for (d, &b) in dst.iter().zip(bytes) {
        d.store(b, Ordering::Relaxed);
    }
    len_atomic.store(bytes.len() as u32, Ordering::Release);
}

fn read_fixed(src: &[AtomicU8], len_atomic: &AtomicU32, fallback: &str) -> String {
    let n = (len_atomic.load(Ordering::Acquire) as usize).min(src.len());
    if n == 0 {
        return fallback.to_string();
    }
    let bytes: Vec<u8> = src[..n].iter().map(|b| b.load(Ordering::Relaxed)).collect();
    String::from_utf8(bytes).unwrap_or_else(|_| fallback.to_string())
}

/// Writes `crash_report_<unix ms>.zip` into `crash_dir`: `crash.dmp`, `attribution.json`,
/// one file per snapshot, `recent_logs.jsonl`, and any extra plain files inside
/// `extra_files_dir` (such as a framework's `causal.json`). Returns the report's path.
///
/// Reserved core entry names (`crash.dmp`, `attribution.json`, `recent_logs.jsonl`) and
/// subdirectories inside `extra_files_dir` are skipped so a hook cannot clobber core report
/// files.
///
/// # Errors
///
/// Any I/O or zip error while creating the report.
pub fn pack_crash_report_zip_with_dir(
    crash_dir: &Path,
    crash_dmp_bytes: &[u8],
    data: &CrashBundleData,
    extra_files_dir: Option<&Path>,
) -> io::Result<PathBuf> {
    fs::create_dir_all(crash_dir)?;
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let zip_path = crash_dir.join(format!("crash_report_{ts_ms}.zip"));
    let file = File::create(&zip_path)?;
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let mut add = |name: &str, bytes: &[u8]| -> io::Result<()> {
        writer.start_file(name, opts).map_err(io::Error::other)?;
        writer.write_all(bytes)
    };

    add("crash.dmp", crash_dmp_bytes)?;
    let attr_json =
        serde_json::to_string_pretty(&data.attribution.to_json()).map_err(io::Error::other)?;
    add("attribution.json", attr_json.as_bytes())?;
    let mut written_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (name, contents) in &data.snapshots {
        if is_snapshot_name(name) && written_names.insert(name.clone()) {
            add(name, contents.as_bytes())?;
        }
    }

    if let Some(dir) = extra_files_dir {
        if dir.is_dir() {
            let mut entries: Vec<(String, PathBuf)> = Vec::new();
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if is_snapshot_name(&name) && written_names.insert(name.clone()) {
                    entries.push((name, path));
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, path) in entries {
                let bytes = fs::read(&path)?;
                add(&name, &bytes)?;
            }
        }
    }

    let mut jsonl = String::new();
    let start = data.recent_logs.len().saturating_sub(RING_BUFFER_CAPACITY);
    for line in &data.recent_logs[start..] {
        jsonl.push_str(line.trim());
        jsonl.push('\n');
    }
    if jsonl.is_empty() {
        jsonl.push_str(&data.attribution.to_json().to_string());
        jsonl.push('\n');
    }
    add("recent_logs.jsonl", jsonl.as_bytes())?;

    writer.finish().map_err(io::Error::other)?;
    Ok(zip_path)
}

/// Writes `crash_report_<unix ms>.zip` into `crash_dir`: `crash.dmp`, `attribution.json`,
/// one file per snapshot, and `recent_logs.jsonl`. Returns the report's path.
///
/// # Errors
///
/// Any I/O or zip error while creating the report.
pub fn pack_crash_report_zip(
    crash_dir: &Path,
    crash_dmp_bytes: &[u8],
    data: &CrashBundleData,
) -> io::Result<PathBuf> {
    pack_crash_report_zip_with_dir(crash_dir, crash_dmp_bytes, data, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::Arc;

    #[test]
    fn fit_json_array_keeps_valid_json_and_counts_what_was_cut() {
        let items: Vec<serde_json::Value> = (0..5_000)
            .map(|i| serde_json::json!(format!("some_long_entry_name_{i:05}")))
            .collect();
        let small = fit_json_array(&items[..3], 1_024);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&small).unwrap(),
            serde_json::json!([
                "some_long_entry_name_00000",
                "some_long_entry_name_00001",
                "some_long_entry_name_00002"
            ])
        );

        let cut = fit_json_array(&items, SNAPSHOT_BYTES);
        assert!(cut.len() <= SNAPSHOT_BYTES);
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&cut).unwrap();
        let marker = parsed.last().unwrap();
        assert_eq!(marker["truncated"], true);
        assert_eq!(marker["total"], 5_000);
        let shown = marker["shown"].as_u64().unwrap() as usize;
        assert_eq!(shown, parsed.len() - 1);
        assert!(shown > 2_000, "only {shown} entries fit in 64 KiB");
    }

    #[test]
    fn attribution_clears_when_guarded_call_returns_on_same_thread_only() {
        let shm = CrashSharedMemory::new_boxed();
        shm.record_attribution(
            "mod_a",
            "on_tick",
            CrashStatus::GuardedFault,
            "guarded_fault",
            0xC000_0005,
            0x1234,
            7,
            0x10,
        );
        assert!(shm.attribution_matches(7, 0xC000_0005, 0x1234));
        assert!(!shm.attribution_matches(8, 0xC000_0005, 0x1234));
        assert!(!shm.attribution_matches(7, 0xC000_0005, 0x9999));

        // Another thread returning from its own guarded call must not clear it.
        assert!(!shm.clear_attribution_for_thread(8, "cleared"));
        assert!(shm.attribution_matches(7, 0xC000_0005, 0x1234));

        assert!(shm.clear_attribution_for_thread(7, "CODE-W1"));
        assert!(!shm.attribution_matches(7, 0xC000_0005, 0x1234));
        assert_eq!(shm.exception_pointers_addr.load(Ordering::Acquire), 0);
        let bundle = shm.to_bundle_data();
        let cleared = bundle.recent_logs.last().unwrap();
        let v: serde_json::Value = serde_json::from_str(cleared).unwrap();
        assert_eq!(v["status"], "attribution_cleared");
        assert_eq!(v["code"], "CODE-W1");
        assert_eq!(v["thread_id"], 7);
    }

    #[test]
    fn record_attribution_writes_valid_escaped_json() {
        let shm = CrashSharedMemory::new_boxed();
        shm.record_attribution(
            "we\"ird\\mod\n",
            "site",
            CrashStatus::GuardedFault,
            "FW-1",
            1,
            2,
            3,
            0,
        );
        let logs = shm.read_recent_logs();
        let v: serde_json::Value = serde_json::from_str(logs.last().unwrap()).unwrap();
        assert_eq!(v["owner"], "we\"ird\\mod\n");
        assert_eq!(v["status"], "guarded_fault");
        assert_eq!(v["code"], "FW-1");
        assert_eq!(v["exception_code"], "0x00000001");
        assert_eq!(v["thread_id"], 3);
    }

    #[test]
    fn long_lines_are_cut_on_a_char_boundary() {
        let shm = CrashSharedMemory::new_boxed();
        let line = "é".repeat(RING_SLOT_BYTES); // 2 bytes per char
        shm.push_log_line(&line);
        let logs = shm.read_recent_logs();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].len() <= RING_SLOT_BYTES);
        assert!(logs[0].chars().all(|c| c == 'é'));
    }

    #[test]
    fn concurrent_writers_never_produce_torn_lines() {
        let shm: Arc<CrashSharedMemory> = Arc::from(CrashSharedMemory::new_boxed());
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let shm = Arc::clone(&shm);
                std::thread::spawn(move || {
                    for i in 0..2_000 {
                        let line =
                            format!("{{\"t\":{t},\"i\":{i},\"pad\":\"{}\"}}", "x".repeat(t * 40));
                        shm.push_log_line(&line);
                    }
                })
            })
            .collect();
        // Read concurrently while the writers run.
        for _ in 0..50 {
            for l in shm.read_recent_logs() {
                serde_json::from_str::<serde_json::Value>(&l).expect("torn line surfaced");
            }
        }
        for t in threads {
            t.join().unwrap();
        }
        let logs = shm.read_recent_logs();
        assert_eq!(logs.len(), RING_BUFFER_CAPACITY);
        for l in logs {
            serde_json::from_str::<serde_json::Value>(&l).unwrap();
        }
    }

    #[test]
    fn snapshot_names_must_be_plain_unreserved_file_names() {
        let shm = CrashSharedMemory::new_boxed();
        assert_eq!(shm.set_snapshot(0, "load_order.json", "[]"), Ok(()));
        for bad in [
            "",
            "../evil.json",
            "dir/file.json",
            r"dir\file.json",
            ".hidden",
            "crash.dmp",
            "attribution.json",
            "recent_logs.jsonl",
            "naïve.json",
        ] {
            assert_eq!(
                shm.set_snapshot(1, bad, "{}"),
                Err(SnapshotError::BadName),
                "{bad}"
            );
        }
        assert_eq!(
            shm.set_snapshot(SNAPSHOT_SLOTS, "x.json", "{}"),
            Err(SnapshotError::NoSuchSlot)
        );
        let big = "x".repeat(SNAPSHOT_BYTES + 1);
        assert_eq!(
            shm.set_snapshot(1, "big.txt", &big),
            Err(SnapshotError::TooLarge)
        );
        // Refused calls leave the slot empty.
        assert_eq!(shm.to_bundle_data().snapshots.len(), 1);
    }

    #[test]
    fn crash_report_zip_holds_dump_attribution_snapshots_and_logs() {
        let dir = std::env::temp_dir().join(format!(
            "sh-crashwatch-zip-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let shm = CrashSharedMemory::new_boxed();
        shm.set_snapshot(0, "load_order.json", r#"["ci_faulty_native"]"#)
            .unwrap();
        shm.set_snapshot(2, "environment.json", r#"{"abi":"0.2"}"#)
            .unwrap();
        shm.push_log_line(r#"{"msg":"boot"}"#);
        shm.record_attribution(
            "ci_faulty_native",
            "on_tick",
            CrashStatus::GuardedFault,
            "guarded_fault",
            0xC000_0005,
            0x0000_7FF7_1234_5678,
            4242,
            0x1000,
        );

        let bundle = shm.to_bundle_data();
        // Not a real minidump: an MDMP-tagged placeholder.
        let synthetic_dmp = b"MDMP\x93\xA7\x00\x00synthetic";
        let zip_path = pack_crash_report_zip(&dir, synthetic_dmp, &bundle).unwrap();
        assert!(zip_path.is_file());

        let mut archive = zip::ZipArchive::new(File::open(&zip_path).unwrap()).unwrap();
        let mut names: Vec<String> = archive
            .file_names()
            .map(|n| n.unwrap().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "attribution.json",
                "crash.dmp",
                "environment.json",
                "load_order.json",
                "recent_logs.jsonl"
            ]
        );

        let mut read = |name: &str| {
            let mut s = Vec::new();
            archive.by_name(name).unwrap().read_to_end(&mut s).unwrap();
            s
        };
        assert_eq!(read("crash.dmp"), synthetic_dmp);
        let attr: serde_json::Value = serde_json::from_slice(&read("attribution.json")).unwrap();
        assert_eq!(attr["owner"], "ci_faulty_native");
        assert_eq!(attr["site"], "on_tick");
        assert_eq!(attr["status"], "guarded_fault");
        assert_eq!(attr["exception_code"], "0xC0000005");
        assert_eq!(attr["exception_address"], "0x00007FF712345678");
        assert_eq!(attr["thread_id"], 4242);
        assert_eq!(read("load_order.json"), br#"["ci_faulty_native"]"#);
        let logs = String::from_utf8(read("recent_logs.jsonl")).unwrap();
        assert_eq!(logs.lines().count(), 2);
        assert!(logs.starts_with(r#"{"msg":"boot"}"#));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_pack_staging_dir_adds_causal_json_without_clobbering_reserved_files() {
        let dir = std::env::temp_dir().join(format!(
            "sh-crashwatch-hook-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let causal_body = br#"{"schema":"fablex.causal-summary/1","suspects":[]}"#;
        fs::write(stage.join("causal.json"), causal_body).unwrap();
        // Attempting to clobber a reserved artifact via the staging folder must be ignored.
        fs::write(stage.join("attribution.json"), b"spoofed").unwrap();

        let shm = CrashSharedMemory::new_boxed();
        let bundle = shm.to_bundle_data();
        let zip_path =
            pack_crash_report_zip_with_dir(&dir, b"MDMP", &bundle, Some(&stage)).unwrap();

        let mut archive = zip::ZipArchive::new(File::open(&zip_path).unwrap()).unwrap();
        let mut causal = Vec::new();
        archive
            .by_name("causal.json")
            .unwrap()
            .read_to_end(&mut causal)
            .unwrap();
        assert_eq!(causal, causal_body);

        let mut attr = Vec::new();
        archive
            .by_name("attribution.json")
            .unwrap()
            .read_to_end(&mut attr)
            .unwrap();
        assert_ne!(attr, b"spoofed");

        let _ = fs::remove_dir_all(&dir);
    }
}
