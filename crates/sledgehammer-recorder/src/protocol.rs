//! The live link's messages: one JSON request per line, one JSON reply per line, over
//! the named pipe `\\.\pipe\sledgehammer-live` the recorder opens inside the game.
//! `sledgehammer-mcp` is the client. Platform-neutral so both sides share it.

use serde::{Deserialize, Serialize};

use sledgehammer_discover::engine_pack::recipe::{Invariant, Step};
pub use sledgehammer_discover::watch_promote::{
    access_form, Access, AccessForm, WatchKind, WatchSpec, PIPE_NAME, WATCH_SLOTS,
};
use sledgehammer_trace::script::Script;

use crate::memscan::{Filter, ValueType};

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

/// A request to the game.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "cmd")]
pub enum Request {
    /// The game's build, the scan and the watch in progress.
    Status,
    /// Starts a scan over the game's writable memory.
    ScanFirst {
        /// What the value is stored as.
        ty: ValueType,
        /// Exact, range or any.
        filter: Filter,
        /// How close floats must be to count as equal (default 0.01).
        #[serde(default)]
        tolerance: Option<f64>,
    },
    /// Narrows the scan.
    ScanNext {
        /// Any filter.
        filter: Filter,
    },
    /// Lists candidates with what they hold now.
    Candidates {
        /// First one.
        #[serde(default)]
        offset: usize,
        /// How many (at most 200).
        #[serde(default)]
        limit: Option<usize>,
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
    },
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
    /// The watched value after the latest hit here, as raw little-endian bits.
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
