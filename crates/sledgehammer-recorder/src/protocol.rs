//! The live link's messages: one JSON request per line, one JSON reply per line, over
//! the named pipe `\\.\pipe\sledgehammer-live` the recorder opens inside the game.
//! `sledgehammer-mcp` is the client. Platform-neutral so both sides share it.

use serde::{Deserialize, Serialize};

use sledgehammer_discover::engine_pack::recipe::{Invariant, Step};
use sledgehammer_trace::script::Script;

use crate::memscan::{Filter, ValueType};

/// Default pipe name (without the `\\.\pipe\` prefix).
pub const PIPE_NAME: &str = "sledgehammer-live";
/// Hardware watchpoints a CPU has.
pub const WATCH_SLOTS: usize = 4;
/// Most frames kept per watchpoint hit.
pub const HIT_FRAMES: usize = 8;
/// Longest script one `play` request may carry: an action or a short sequence, never
/// an unattended hour.
pub const MAX_LIVE_PLAY_MS: u64 = 10 * 60 * 1000;

/// What a watchpoint fires on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WatchKind {
    /// Writes only.
    #[default]
    Write,
    /// Reads and writes.
    Access,
}

/// One address to watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchSpec {
    /// Address in the game process, aligned to `len`.
    pub addr: u64,
    /// 1, 2, 4 or 8 bytes.
    pub len: u8,
    /// Writes or any access.
    #[serde(default)]
    pub kind: WatchKind,
}

impl WatchSpec {
    /// Why the CPU cannot watch this, if it cannot.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        if !matches!(self.len, 1 | 2 | 4 | 8) {
            return Some(format!("len {} must be 1, 2, 4 or 8", self.len));
        }
        if self.addr == 0 || !self.addr.is_multiple_of(u64::from(self.len)) {
            return Some(format!(
                "address {:#x} must be non-zero and aligned to {}",
                self.addr, self.len
            ));
        }
        None
    }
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
    /// Arms hardware watchpoints on every game thread (replacing any) and clears hits.
    Watch {
        /// At most four.
        specs: Vec<WatchSpec>,
    },
    /// What has touched the watched addresses so far.
    Hits,
    /// Disarms the watchpoints (the hits stay readable).
    Unwatch,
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
    },
    /// AI-run session: the session is over. Any play in progress is stopped, the
    /// recorder writes its last window and the harness closes the game.
    End,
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

/// How the accessing instruction addressed the watched value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessForm {
    /// `[reg + offset]`: a field of an object (a class when `class` is set).
    Field,
    /// `[base + index * scale + offset]`: an element of an array (often one of several
    /// parallel arrays, one per property, indexed by entity).
    Array,
    /// `[rip + d]`: a global in the game module.
    Global,
    /// Anything else (string instructions, absolute addresses).
    Other,
}

/// The instruction that touched a watched value, decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// RVA of the instruction.
    pub insn_rva: u32,
    /// The instruction in Intel syntax.
    pub text: String,
    /// The addressing form.
    pub form: AccessForm,
    /// Base register and its value at the first hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<(String, u64)>,
    /// Index register and its value at the first hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<(String, u64)>,
    /// Index scale (1 when there is no index).
    pub scale: u32,
    /// Displacement: the field offset for [`AccessForm::Field`].
    pub offset: i64,
    /// For [`AccessForm::Global`]: the global's RVA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_rva: Option<u32>,
    /// For [`AccessForm::Field`]: the object's class (decorated RTTI name), when its
    /// first pointer is a vtable of the game module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// That vtable's RVA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtable_rva: Option<u32>,
}

/// Classifies a memory operand. `base` is `None` for RIP-relative or absolute forms.
#[must_use]
pub fn access_form(rip_relative: bool, has_base: bool, has_index: bool) -> AccessForm {
    match (rip_relative, has_base, has_index) {
        (true, _, _) => AccessForm::Global,
        (false, true, false) => AccessForm::Field,
        (false, _, true) => AccessForm::Array,
        _ => AccessForm::Other,
    }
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
