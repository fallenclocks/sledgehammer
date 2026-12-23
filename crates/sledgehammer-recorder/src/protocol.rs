//! The live link's messages: one JSON request per line, one JSON reply per line, over
//! the named pipe `\\.\pipe\sledgehammer-live` the recorder opens inside the game.
//! `sledgehammer-mcp` is the client. Platform-neutral so both sides share it.

use serde::{Deserialize, Serialize};

use sledgehammer_discover::engine_pack::recipe::{Invariant, Step};
pub use sledgehammer_discover::marked_save::{Mark, MarkedReport, Moved, MAX_MARKS};
pub use sledgehammer_discover::watch_promote::{
    access_form, Access, AccessForm, WatchKind, WatchSpec, PIPE_NAME, WATCH_SLOTS,
};
use sledgehammer_trace::script::Script;

use crate::memscan::{Filter, ValueType};

pub use crate::feed::{
    BurstFrame, FrameTelemetry, HudRoi, MotionState, ReactAction, ReactTrigger, RoiMetrics,
    TriggerMatch, MAX_HUD_ROIS, MAX_REACT_ACTIONS, MAX_REACT_TIMEOUT_MS, MAX_REACT_TRIGGERS,
};
pub use crate::pointer_path::{
    PointerChain, PointerSearchReport, DEFAULT_POINTER_DEPTH, DEFAULT_POINTER_MAX_OFFSET,
    DEFAULT_POINTER_RESULTS, MAX_POINTER_DEPTH, MAX_POINTER_MAX_OFFSET, MAX_POINTER_RESULTS,
    MIN_POINTER_MAX_OFFSET,
};

/// Most frames kept per watchpoint hit.
pub const HIT_FRAMES: usize = 8;
/// Most simultaneous passive function canaries armed over the live link.
pub const MAX_CANARIES: usize = 4;
/// Most table entries scanned by one `probe_table` request.
pub const MAX_PROBE_ENTRIES: u32 = 256;
/// Most pointer-dereference hops followed by one `probe_memory` request.
pub const MAX_PROBE_DEREFS: usize = 4;
/// Most scalar values returned by one `probe_memory` request.
pub const MAX_PROBE_VALUES: u32 = 16;
/// Longest script one `play` request may carry: an action or a short sequence, never
/// an unattended hour.
pub const MAX_LIVE_PLAY_MS: u64 = 10 * 60 * 1000;
/// Most named concurrent memory-scan slots kept in memory at once.
pub const MAX_SCAN_SLOTS: usize = 16;
/// Most independent queries accepted in one single-pass `scan_batch` request.
pub const MAX_BATCH_SCANS: usize = 8;
/// Default half-width in bytes for a locality-first `near` memory scan (64 KiB).
pub const DEFAULT_NEAR_RADIUS: u64 = 64 * 1024;
/// Minimum half-width in bytes for a locality-first `near` memory scan (4 KiB).
pub const MIN_NEAR_RADIUS: u64 = 4 * 1024;
/// Maximum half-width in bytes for a locality-first `near` memory scan (4 MiB).
pub const MAX_NEAR_RADIUS: u64 = 4 * 1024 * 1024;
/// Default number of 1-hop heap child pointers followed by `probe_diff`.
pub const DEFAULT_DIFF_CHILDREN: usize = 8;
/// Hard cap on 1-hop heap child pointers followed by `probe_diff`.
pub const MAX_DIFF_CHILDREN: usize = 16;
/// Hard cap on named object diff baselines retained in memory.
pub const MAX_DIFF_SNAPSHOTS: usize = 16;

/// One query inside a single-pass [`Request::ScanBatch`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanBatchItem {
    /// Named slot that will store this query's candidates (for later `scan_next`/`candidates`).
    pub slot: String,
    /// What the value is stored as.
    pub ty: ValueType,
    /// Exact, range, or any.
    pub filter: Filter,
    /// How close floats must be to count as equal (default 0.01).
    #[serde(default)]
    pub tolerance: Option<f64>,
}

/// One changed 4-byte numeric slot reported by [`Request::ProbeDiff`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDelta {
    /// Hex byte offset inside the root object (or child component when `parent_offset` is set).
    pub offset: String,
    /// Exact live address (`base + offset`) ready to pass straight to `live_watch`.
    pub watch_addr: String,
    /// Hex byte offset of the pointer inside the root object when this field belongs to a
    /// 1-hop child component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_offset: Option<String>,
    /// Live base address of the 1-hop child component, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_base: Option<String>,
    /// Vtable RVA of the 1-hop child component when its first qword points into the main module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_vtable_rva: Option<String>,
    /// Previous value decoded as signed 32-bit integer.
    pub old_i32: i32,
    /// Current value decoded as signed 32-bit integer.
    pub new_i32: i32,
    /// Signed integer difference (`new_i32 - old_i32`).
    pub delta_i32: i64,
    /// Previous value decoded as 32-bit float when both values are plausible finite floats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_f32: Option<f64>,
    /// Current value decoded as 32-bit float when both values are plausible finite floats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_f32: Option<f64>,
    /// Floating-point difference (`new_f32 - old_f32`) when both values are plausible finite floats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_f32: Option<f64>,
}

/// One changed 8-byte pointer slot reported by [`Request::ProbeDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerDelta {
    /// Hex byte offset of the pointer slot inside its object.
    pub offset: String,
    /// Hex byte offset of the parent pointer when inside a 1-hop child component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_offset: Option<String>,
    /// Previous pointer value (hex).
    pub old_addr: String,
    /// Current pointer value (hex).
    pub new_addr: String,
    /// Main-module RVA of `new_addr` when it lies inside the game module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_rva: Option<String>,
}

fn is_likely_64bit_ptr(q: u64, module: (u64, u64)) -> bool {
    let (mod_base, mod_size) = module;
    if mod_size > 0 && q >= mod_base && q < mod_base.saturating_add(mod_size) {
        return true;
    }
    // Real Windows x64 heap/module pointers are 8-byte aligned, above 4 GiB (non-zero
    // high dword), and not exact 4 GiB multiples (non-zero low dword) — preventing 32-bit
    // ints/floats adjacent to zero padding from being misclassified as 64-bit pointers.
    (0x1_0000_0000..0x7FFF_FFFF_0000).contains(&q) && (q & 0x7) == 0 && (q & 0xFFFF_FFFF) != 0
}

fn is_pointer_swap(old_q: u64, new_q: u64, module: (u64, u64)) -> bool {
    if old_q == new_q {
        return false;
    }
    let old_ptr = is_likely_64bit_ptr(old_q, module);
    let new_ptr = is_likely_64bit_ptr(new_q, module);
    match (old_ptr, new_ptr) {
        (true, true) => {
            (old_q & 0xFFFF_FFFF) != (new_q & 0xFFFF_FFFF) || (old_q >> 32) != (new_q >> 32)
        }
        (true, false) => new_q == 0,
        (false, true) => old_q == 0,
        (false, false) => false,
    }
}

fn plausible_f32(bits: u32) -> Option<f64> {
    if bits == 0 {
        return Some(0.0);
    }
    let v = f32::from_bits(bits);
    if v.is_finite() && !v.is_subnormal() && v.abs() <= 10_000_000.0 && v.abs() >= 1e-4 {
        Some((f64::from(v) * 1000.0).round() / 1000.0)
    } else {
        None
    }
}

/// Platform-neutral structural byte differ for [`Request::ProbeDiff`].
///
/// Compares `old` and `new` snapshots of an object at `base` (returning only structured
/// numeric `i32`/`f32` deltas and 8-byte pointer swaps — never raw byte dumps or strings).
#[must_use]
pub fn diff_object_bytes(
    base: u64,
    old: &[u8],
    new: &[u8],
    module: (u64, u64),
    parent_offset: Option<usize>,
    child_vtable_rva: Option<&str>,
    max_changes: usize,
) -> (Vec<FieldDelta>, Vec<PointerDelta>) {
    let span = old.len().min(new.len());
    let (mod_base, mod_size) = module;
    let mod_end = mod_base.saturating_add(mod_size);
    let parent_hex = parent_offset.map(|p| format!("{p:#x}"));
    let child_base = parent_offset.map(|_| format!("{base:#x}"));
    let child_vt = child_vtable_rva.map(str::to_owned);

    let mut fields = Vec::new();
    let mut pointers = Vec::new();
    let mut off = 0usize;
    while off + 4 <= span {
        if (off & 7) == 0 && off + 8 <= span {
            let old_q = u64::from_le_bytes(old[off..off + 8].try_into().unwrap_or([0; 8]));
            let new_q = u64::from_le_bytes(new[off..off + 8].try_into().unwrap_or([0; 8]));
            if is_pointer_swap(old_q, new_q, module) {
                if pointers.len() < 32 {
                    let new_rva = (mod_size > 0 && new_q >= mod_base && new_q < mod_end)
                        .then(|| format!("{:#x}", new_q - mod_base));
                    pointers.push(PointerDelta {
                        offset: format!("{off:#x}"),
                        parent_offset: parent_hex.clone(),
                        old_addr: format!("{old_q:#x}"),
                        new_addr: format!("{new_q:#x}"),
                        new_rva,
                    });
                }
                off += 8;
                continue;
            }
        }

        let old_u = u32::from_le_bytes(old[off..off + 4].try_into().unwrap_or([0; 4]));
        let new_u = u32::from_le_bytes(new[off..off + 4].try_into().unwrap_or([0; 4]));
        if old_u != new_u && fields.len() < max_changes {
            let old_i32 = old_u as i32;
            let new_i32 = new_u as i32;
            let delta_i32 = i64::from(new_i32) - i64::from(old_i32);
            let (old_f32, new_f32, delta_f32) = match (plausible_f32(old_u), plausible_f32(new_u)) {
                (Some(a), Some(b)) => (Some(a), Some(b), Some(((b - a) * 1000.0).round() / 1000.0)),
                _ => (None, None, None),
            };
            fields.push(FieldDelta {
                offset: format!("{off:#x}"),
                watch_addr: format!("{:#x}", base.saturating_add(off as u64)),
                parent_offset: parent_hex.clone(),
                child_base: child_base.clone(),
                child_vtable_rva: child_vt.clone(),
                old_i32,
                new_i32,
                delta_i32,
                old_f32,
                new_f32,
                delta_f32,
            });
        }
        off += 4;
    }
    (fields, pointers)
}

/// The DR7 value that arms `slots` (index = debug register 0 to 3), local enables only.
#[must_use]
pub fn dr7(slots: &[Option<WatchSpec>]) -> u64 {
    let mut v = 0u64;
    for (i, s) in slots.iter().take(WATCH_SLOTS).enumerate() {
        let Some(s) = s else { continue };
        let rw: u64 = match s.kind {
            WatchKind::Write => 0b01,
            WatchKind::Access => 0b11,
        };
        let len: u64 = match s.len {
            1 => 0b00,
            2 => 0b01,
            8 => 0b10,
            _ => 0b11,
        };
        v |= 1 << (2 * i);
        v |= (rw | (len << 2)) << (16 + 4 * i);
    }
    v
}

/// Whether an AVX-512 masked access to `size` bytes at `at`, in elements of `element`
/// bytes chosen by `mask`, reaches over the `len` watched bytes at `watched` but leaves
/// every one of them out. `false` when the two ranges do not even meet.
#[must_use]
pub fn mask_leaves_out(
    at: u64,
    size: u64,
    element: u64,
    mask: u64,
    watched: u64,
    len: u64,
) -> bool {
    if element == 0 {
        return false;
    }
    let mut met = false;
    for byte in watched..watched.saturating_add(len) {
        let Some(off) = byte.checked_sub(at).filter(|o| *o < size) else {
            continue;
        };
        met = true;
        if mask.checked_shr((off / element) as u32).unwrap_or(0) & 1 != 0 {
            return false;
        }
    }
    met
}

/// A request to the game.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "cmd")]
pub enum Request {
    /// The game's build, the scan and the watch in progress.
    Status,
    /// Starts a scan over the game's writable memory (or a locality window around `near`).
    ScanFirst {
        /// What the value is stored as.
        ty: ValueType,
        /// Exact, range or any.
        filter: Filter,
        /// How close floats must be to count as equal (default 0.01).
        #[serde(default)]
        tolerance: Option<f64>,
        /// Optional named scan slot (default `"default"`), allowing concurrent scans.
        #[serde(default)]
        slot: Option<String>,
        /// Optional center address for a fast locality-first scan (`[near - radius, near + radius)`).
        #[serde(default)]
        near: Option<u64>,
        /// Optional half-width in bytes when `near` is set (default 64 KiB, `4 KiB..=4 MiB`).
        #[serde(default)]
        near_radius: Option<u64>,
    },
    /// Runs up to [`MAX_BATCH_SCANS`] first scans into named slots in a single pass over memory.
    ScanBatch {
        /// Independent queries to seed simultaneously (1..=[`MAX_BATCH_SCANS`]).
        queries: Vec<ScanBatchItem>,
        /// Optional center address restricting all queries in the batch to a locality window.
        #[serde(default)]
        near: Option<u64>,
        /// Optional half-width in bytes when `near` is set (default 64 KiB, `4 KiB..=4 MiB`).
        #[serde(default)]
        near_radius: Option<u64>,
    },
    /// Looks for the numbers of a marked save, all in one pass over the game's memory, and
    /// works out what kind of object holds them ([`crate::marked_save`]). Replaces the last
    /// such search.
    Marked {
        /// The numbers, 1 to [`MAX_MARKS`].
        marks: Vec<Mark>,
    },
    /// The places of one mark that hold another number now, which its last `marked` search
    /// found and the game changed since.
    MarkedMoved {
        /// The mark's name.
        mark: String,
    },
    /// Narrows the scan.
    ScanNext {
        /// Any filter.
        filter: Filter,
        /// Optional named scan slot (default `"default"`).
        #[serde(default)]
        slot: Option<String>,
    },
    /// Lists candidates with what they hold now.
    Candidates {
        /// First one.
        #[serde(default)]
        offset: usize,
        /// How many (at most 200).
        #[serde(default)]
        limit: Option<usize>,
        /// Optional named scan slot (default `"default"`).
        #[serde(default)]
        slot: Option<String>,
    },
    /// Writes a value, to confirm a candidate is what it seems (set ammo to 99, look).
    Write {
        /// Address.
        addr: u64,
        /// What it is stored as.
        ty: ValueType,
        /// The new value.
        value: f64,
    },
    /// Reads one value at one address, with the checks of `write` (mapped, writable game
    /// data): the mutation check reads a value before it writes one and again after it
    /// restores it.
    Read {
        /// Address.
        addr: u64,
        /// What it is stored as.
        ty: ValueType,
    },
    /// Arms hardware watchpoints on every game thread (replacing any) and clears hits.
    Watch {
        /// At most four.
        specs: Vec<WatchSpec>,
    },
    /// What has touched the watched addresses so far.
    Hits,
    /// Disarms the watchpoints (the hits stay readable).
    Unwatch,
    /// Arms passive read-only hit-counting canaries on up to [`MAX_CANARIES`]
    /// executable game-module RVAs (replacing any previously armed set).
    CanaryArm {
        /// Unique executable RVAs inside the main game module (`1..=MAX_CANARIES`).
        rvas: Vec<u32>,
    },
    /// Reads the current hit counts of all armed canaries, optionally resetting
    /// the counters atomically to zero.
    CanaryRead {
        /// When true, atomically swap each counter back to zero as it is read.
        #[serde(default)]
        reset: bool,
    },
    /// Disarms all armed function canaries and restores every original prologue.
    CanaryDisarm,
    /// Arms a non-destructive `RCX` (`this`-pointer) capture behavioral probe on one executable RVA.
    ProbeArmCapture {
        /// Executable function RVA inside the main game module.
        rva: u32,
    },
    /// Arms a reversible constant `u64` return-value override probe on one executable RVA.
    ProbeArmReturn {
        /// Executable function RVA inside the main game module.
        rva: u32,
        /// Constant value returned in `RAX` while armed.
        value: u64,
    },
    /// Reads hit count and captured/override value of the armed behavioral probe.
    ProbeRead,
    /// Disarms the armed behavioral probe and restores original prologue bytes.
    ProbeDisarm,
    /// Read-only live structural probe of a registry table, vtable, or descriptor array
    /// starting at `module_base + rva` (or dereferencing `*(u64*)(module_base + rva)` first).
    /// Returns structural counts only, never raw memory dumps.
    ProbeTable {
        /// Table or pointer-to-table RVA inside the main game module.
        rva: u32,
        /// Byte stride between adjacent entries (`8..=4096`).
        stride: u32,
        /// Maximum entries to scan (default 64, at most [`MAX_PROBE_ENTRIES`]).
        #[serde(default)]
        max_entries: Option<u32>,
        /// Byte offset inside each entry of a pointer to check for validity / module membership.
        #[serde(default)]
        ptr_offset: Option<u32>,
        /// Optional byte offset inside each entry of a `const char*` (or inline ASCII) name.
        #[serde(default)]
        name_offset: Option<u32>,
        /// When true, read `u64` at `module_base + rva` as the base address of the table.
        #[serde(default)]
        deref_first: bool,
    },
    /// Read-only live pointer-chain and bounded scalar probe starting at `module_base + rva`.
    /// Follows `deref_offsets` (at most [`MAX_PROBE_DEREFS`] hops) and reads `1..=MAX_PROBE_VALUES`
    /// typed scalars using guarded kernel reads.
    ProbeMemory {
        /// Base global/static RVA inside the main game module.
        rva: u32,
        /// Pointer-chain byte offsets: each hop reads `u64` at `addr` then adds `offset`.
        #[serde(default)]
        deref_offsets: Vec<u32>,
        /// Scalar element type.
        ty: ValueType,
        /// Number of contiguous elements to read (`1..=MAX_PROBE_VALUES`).
        count: u32,
    },
    /// Reads the game's registries from its descriptor objects: objects behind a
    /// vtable of the game module, grouped by vtable, read as name and function or
    /// name and offset (`sledgehammer_discover::live_registry`).
    Registries {
        /// Fewest objects that make a group worth reading (default 4).
        #[serde(default)]
        min_objects: Option<usize>,
        /// Most entries listed per group (default and at most 200).
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Runs one `loaded_image` walk recipe of an engine pack over a private copy of
    /// the game module as it is mapped now (pages it cannot read stay unread), and
    /// replies with its rows. Read-only; the copy is dropped before the reply.
    Walk {
        /// The recipe's steps.
        steps: Vec<Step>,
        /// The recipe's invariants: one failure rejects the whole output.
        invariants: Vec<Invariant>,
    },
    /// AI-run session: replays a short play script into the game and returns at once
    /// (`play_status` says how it is going). Refused unless the developer started the
    /// recording as an AI session, while they hold input with Pause, while another
    /// play is running, and for keys that leave the game
    /// ([`sledgehammer_trace::script::check_ai_input`]). Input is sent only while the
    /// game window is in front, and a click only while the pointer is over it.
    Play {
        /// The script: at most [`MAX_LIVE_PLAY_MS`] long.
        script: Script,
    },
    /// AI-run session: how the play in progress, or the last one, is going.
    PlayStatus,
    /// AI-run session: stops the play in progress and releases every key.
    PlayStop,
    /// AI-run session: a picture of the game window, saved next to the trace. Taken
    /// only while the game window is in front.
    Screenshot {
        /// Part of the file name (default `shot`).
        #[serde(default)]
        label: Option<String>,
        /// Longest side in pixels (default 1280, 320 to 3840).
        #[serde(default)]
        max_side: Option<u32>,
        /// JPEG quality (default 85).
        #[serde(default)]
        quality: Option<u8>,
        /// Also return the file's bytes as base64.
        #[serde(default)]
        inline: bool,
        /// Optional normalized `[x, y, w, h]` sub-rectangle (`0..=1000` permille of the
        /// game window) captured at native resolution before scaling, for reading small
        /// HUD counters.
        #[serde(default)]
        crop: Option<[u16; 4]>,
        /// Also return the picture's `96x60` brightness grid (`thumb`, hex), which a
        /// client compares with grids of screens it knows.
        #[serde(default)]
        thumb: bool,
    },
    /// AI-run session: the game window's `96x60` brightness grid now, as `thumb` of a
    /// `screenshot` would hold it. Writes no picture.
    Thumbnail,
    /// AI-run session: polls cheap `96x60` grayscale thumbnails + 64-bit `dhash` layout
    /// fingerprints (`FrameGate`) until the game window settles (consecutive frames stay
    /// within `max_diff` OR `max_dhash_bits` for `stable_ms`), without writing screenshots
    /// to disk while polling.
    WaitSettled {
        /// Maximum time to wait in milliseconds (default 10000, max 60000).
        #[serde(default)]
        timeout_ms: Option<u64>,
        /// Thumbnail sampling interval in milliseconds (default 150, 50..=1000).
        #[serde(default)]
        poll_ms: Option<u64>,
        /// How long consecutive frames must remain stable (default 450, 100..=5000).
        #[serde(default)]
        stable_ms: Option<u64>,
        /// Maximum mean absolute luma difference (`0.0..=255.0`, default 2.5) considered stable.
        #[serde(default)]
        max_diff: Option<f64>,
        /// Maximum 64-bit `dhash` layout distance (`0..=64`, default 3) considered stable
        /// even when subtle background shaders or rain animate.
        #[serde(default)]
        max_dhash_bits: Option<u32>,
        /// When true, first wait until the screen changes by at least `max_diff` (or more
        /// than `max_dhash_bits` layout bits) from the initial frame before checking stability.
        #[serde(default)]
        wait_for_change: bool,
    },
    /// AI-run session: brings the game's main visible window to the foreground (restoring
    /// it if minimized) so screenshots and input can proceed without manual window clicks.
    FocusGame,
    /// AI-run session (Wave 4A): registers or updates named HUD ROIs (`0..=12`), optionally
    /// labels the current `dhash` in the zero-token `SceneCache`, captures one frame via the
    /// persistent WGC feed, and returns structured HUD/motion/damage telemetry with zero
    /// vision-LLM tokens.
    HudWatch {
        /// Optional replacement list of named HUD ROIs (`0..=12`). When `None`, keeps the
        /// currently registered ROIs (unless `clear == true`).
        #[serde(default)]
        rois: Option<Vec<HudRoi>>,
        /// Optional scene state ID to associate with the current frame's `dhash` in the
        /// zero-token `SceneCache` (e.g., `"world_hud"`, `"pause_menu"`, `"inventory"`).
        #[serde(default)]
        learn_scene: Option<String>,
        /// When `true`, clears all registered ROIs, cached scenes, and rolling samples.
        #[serde(default)]
        clear: bool,
    },
    /// AI-run session (Wave 4A): returns up to `max_frames` (`1..=5`, default `4`) recent
    /// compact keyframes from the rolling live-feed ring buffer, capturing the latest frame
    /// first so transient combat hits or menu flashes can be replayed cleanly.
    FeedBurst {
        /// Number of recent keyframes to return (`1..=5`, default `4`).
        #[serde(default)]
        max_frames: Option<usize>,
        /// Max pixel side for the freshly captured keyframe (`240..=1280`, default `640`).
        #[serde(default)]
        max_side: Option<u32>,
        /// Include base64-encoded JPEGs in the reply (default `true`).
        #[serde(default)]
        inline: bool,
    },
    /// AI-run session (Wave 4B): runs a native 30 Hz reactive loop inside the game process.
    /// Optionally plays `play_script`, polls persistent WGC telemetry + watchpoints + live
    /// memory against `triggers`, and executes all `actions` atomically in `< 5 ms` on the
    /// exact frame a trigger fires (e.g., damage flash -> `scan_next(decreased)` + `pause_game`).
    React {
        /// Maximum watch duration in ms (`200..=30000`, default `10000`).
        #[serde(default)]
        timeout_ms: Option<u64>,
        /// Polling interval in ms (`20..=250`, default `33` for ~30 Hz).
        #[serde(default)]
        poll_ms: Option<u64>,
        /// Optional validated play script launched immediately after baseline capture.
        #[serde(default)]
        play_script: Option<Script>,
        /// Triggers to evaluate (`1..=8`). First firing trigger executes `actions`.
        triggers: Vec<ReactTrigger>,
        /// Atomic reflex actions executed immediately when any trigger fires (`0..=8`).
        #[serde(default)]
        actions: Vec<ReactAction>,
    },
    /// AI-run session (Wave 4B): bounded closed-loop traversal primitive (`<= 15 s`). Holds
    /// `move_key` (default `"W"`) while monitoring 30 Hz optical flow; if visually stuck on a
    /// wall for `stuck_ms`, injects a brief strafe + camera turn (`turn_dx`) to unstick;
    /// immediately halts and executes `actions` if any `ReactTrigger` fires.
    Steer {
        /// Validated forward movement key (default `"W"`).
        #[serde(default)]
        move_key: Option<String>,
        /// Maximum steering duration in ms (`500..=15000`, default `6000`).
        #[serde(default)]
        timeout_ms: Option<u64>,
        /// Consecutive low-motion duration in ms before an unstuck maneuver triggers (default `700`).
        #[serde(default)]
        stuck_ms: Option<u64>,
        /// Relative horizontal mouse turn in pixels during an unstuck maneuver (default `180`).
        #[serde(default)]
        turn_dx: Option<i32>,
        /// Optional stop/reflex triggers (`0..=8`).
        #[serde(default)]
        triggers: Vec<ReactTrigger>,
        /// Atomic reflex actions executed if a trigger fires (`0..=8`).
        #[serde(default)]
        actions: Vec<ReactAction>,
    },
    /// Read-only live structural summary of an object in memory (`base + 0..size`, max 1024
    /// bytes), typically a watchpoint hit's `base` pointer: reports vtable RVA (if in main
    /// module) and non-zero scalar/pointer slots by offset (never raw byte dumps or strings).
    ProbeObject {
        /// Base address of the live object (for example from `live_hits` `access.base`).
        base: u64,
        /// Byte span to inspect (default 512, clamped to `64..=1024`).
        #[serde(default)]
        size: Option<u32>,
    },
    /// Read-only live structural delta-diff of an object at `base` (`64..=1024` bytes) and
    /// optionally up to `max_children` (`0..=16`, default `8`) 1-hop heap child pointers
    /// (`64..=512` bytes each). First call (or `reset: true`) stores a baseline under `label`;
    /// subsequent calls report only changed numeric slots (`i32`/`f32`) and pointer swaps
    /// with ready-to-watch `watch_addr` values (never raw bytes or strings).
    ProbeDiff {
        /// Base address of the live object (for example from `live_hits` `access.base`).
        base: u64,
        /// Byte span to snapshot on the root object (default 512, clamped to `64..=1024`).
        #[serde(default)]
        size: Option<u32>,
        /// Optional baseline key (default `"default"`).
        #[serde(default)]
        label: Option<String>,
        /// When true (default), also snapshot up to `max_children` readable 1-hop heap pointers.
        #[serde(default)]
        follow_pointers: Option<bool>,
        /// Maximum 1-hop child pointers to follow (default 8, max 16).
        #[serde(default)]
        max_children: Option<u32>,
        /// When true, discard any prior baseline for `label` and record a fresh baseline.
        #[serde(default)]
        reset: bool,
        /// When true (default), replace the stored baseline with the new snapshot after diffing.
        #[serde(default)]
        update_baseline: Option<bool>,
    },
    /// Read-only bounded static root pointer-chain finder (Wave 4C): walks writable
    /// main-module `.data`/`.bss` roots up to `max_depth` (`1..=3`, default `2`) hops to
    /// locate verified static pointer paths reaching `target` (never raw dumps or strings).
    PointerPath {
        /// Live heap or static address to anchor back to a static module global.
        target: u64,
        /// Maximum pointer dereference depth (`1..=3`, default `2`).
        #[serde(default)]
        max_depth: Option<u32>,
        /// Maximum positive struct byte offset per hop (`64..=16384`, default `4096`).
        #[serde(default)]
        max_offset: Option<u32>,
        /// Maximum verified chains to return (`1..=32`, default `16`).
        #[serde(default)]
        max_results: Option<usize>,
    },
    /// AI-run session: turns the user-input guard on or off. While it is on, any
    /// keyboard or mouse input that Autopilot did not send latches the guard, and the
    /// session sends no input again; `status` reports it as `session.input_guard`. The
    /// reply is the guard's state. Fails when the hook cannot be installed. Turning it
    /// off never clears a latch.
    InputGuard {
        /// On or off.
        on: bool,
    },
    /// AI-run session: the session is over. Any play in progress is stopped, the
    /// recorder writes its last window and the harness closes the game.
    End,
    /// Autopilot only. A separate command prevents an older recorder from
    /// ignoring new fields on the standalone end command.
    GuardedEnd {
        /// The process originally verified by the driver.
        pid: u32,
        /// Its build.
        exe_sha256: String,
        /// Identity installed when this session was attached.
        attachment_id: String,
        /// Child-only handoff, absent for an independently started game.
        launch_id: Option<String>,
    },
    /// Enable the input guard only for the verified Autopilot attachment.
    GuardedInputGuard {
        /// The process originally verified by the driver.
        pid: u32,
        /// Its build.
        exe_sha256: String,
        /// Identity installed when this session was attached.
        attachment_id: String,
        /// Child-only handoff, absent for an independently started game.
        launch_id: Option<String>,
    },
}

/// One distinct place that touched a watched address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    /// Which watchpoint.
    pub slot: usize,
    /// How many times.
    pub count: u64,
    /// RVA of the instruction right after the access (the CPU reports a data
    /// watchpoint once the instruction has run), then return addresses, innermost
    /// first; game module only.
    pub frames: Vec<u32>,
    /// Function start of each frame, where the exception table knows it.
    pub functions: Vec<Option<u32>>,
    /// How many of them left another value than they found.
    #[serde(default)]
    pub changes: u64,
    /// The place of its first change among those of all the code that changed something, from
    /// 1; 0 when it changed nothing. What changes a number comes before what copies it.
    #[serde(default)]
    pub order: u64,
    /// The watched value after the latest hit here that changed it, or after the latest hit
    /// when none did, as raw little-endian bits. Code that writes the same value on every
    /// frame would otherwise hide its one change before anyone asks.
    pub last_bits: u64,
    /// The value just before that hit (after the hit before it, from any place).
    pub old_bits: u64,
    /// The accessing instruction and what it says about the data, when it could be
    /// decoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
}

/// Counters of a watch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchState {
    /// What is armed (index = slot).
    pub specs: Vec<Option<WatchSpec>>,
    /// Hits per slot, including ones outside the game module.
    pub totals: Vec<u64>,
    /// Hits whose place did not fit in the table.
    pub dropped: u64,
    /// Threads the watchpoints are set on.
    pub threads: u64,
    /// Times a thread's debug registers had been cleared by something else and were set
    /// again (the game or its protection may reset them).
    pub rearmed: u64,
    /// Slots disarmed because they were hit too often (a value written every frame).
    pub over_budget: Vec<usize>,
}

/// One passive function canary's hit count since arming or the previous reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryCount {
    /// Function RVA inside the main game module.
    pub rva: u32,
    /// Number of times this function was entered during the window.
    pub hits: u64,
}
