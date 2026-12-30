//! The background recorder of the verify stage. Developer-only.
//!
//! While someone plays, a sampling thread stops each game thread for a few
//! microseconds, copies its registers and the top of its stack, lets it go, and then
//! walks the copy to find every game function on the stack. Each sample counts every
//! function on the stack once (inclusive), so a short function that runs only when the
//! player jumps shows up together with its callers. Keys and buttons are polled on the
//! same thread. Everything goes to a [`sledgehammer_trace`] file, one window at a time.
//!
//! No hooks, no patched bytes: the game's code is never modified. While a thread is
//! stopped, the recorder only reads its registers and copies memory into a buffer it
//! allocated beforehand, so it can never wait on a lock the stopped thread holds.
//!
//! A [`script`] (timed input an AI model wrote) can be replayed into the game while
//! recording, so the model can run its own experiments overnight and read the trace
//! afterwards; each `marker` step lands in the trace as a `script` event.
//!
//! A `Harvester` (Windows) runs the discovery harvest over a copy of the running game
//! module, for EXEs whose code is protected on disk, and writes only what it derives.
//!
//! A `LiveServer` (Windows) opens a named pipe the MCP server talks to while someone
//! plays: [`memscan`] value scans ("which address holds the ammo?") and hardware
//! watchpoints ("which function writes it?"), in [`protocol`] messages.
//!
//! In an AI-run session (the developer starts the recording as one) the same pipe
//! also replays short scripts into the game and takes pictures of the game window:
//! [`shots`] stores them next to the trace and [`frame`] holds the picture code.
//!
//! An [`os_events::OsEventTap`] (Windows) wraps the framework's file policy and notes
//! saves and loads with the call path of the thread that made them, for
//! `sledgehammer_discover::lifecycle`.
//!
//! An optional [`input_guard`] watches the keyboard and the mouse and latches when input
//! that Autopilot did not send arrives (a low-level hook on Windows).
//!
//! The pure parts ([`Aggregator`], [`KeyTracker`], [`rebase`], [`script`], [`memscan`],
//! [`protocol`], [`frame`], the store of [`shots`]) are platform-neutral and tested on
//! any OS; the sampler, the player, the harvester, the screen capture and the live link
//! are Windows-only.

#![deny(missing_docs)]

use std::collections::HashMap;
use std::io::{self, Write};

use sledgehammer_trace::TraceWriter;

pub mod audio;
pub mod feed;
pub mod frame;
pub mod input_guard;
pub mod marked_save;
pub mod memscan;
pub mod os_events;
#[cfg(windows)]
pub mod outside;
pub mod pointer_path;
pub mod protocol;
pub mod sheets;
pub mod shots;
pub use sledgehammer_trace::script;

#[cfg(windows)]
pub use audio::AudioRecorder;
pub use audio::{
    parse_wav_header, AudioConfig, AudioError, AudioSyncMetadata, WavHeaderInfo, WavWriter,
    AUDIO_SYNC_SCHEMA,
};

#[cfg(windows)]
mod capture;

/// Serve one local Story Mode screen observer in a dedicated recorder process.
///
/// # Errors
/// Stops on a gate failure, changed launch, capture failure or disconnected reader.
#[cfg(windows)]
pub fn story_screens() -> Result<(), String> {
    use sledgehammer_emu::process::screen_identity;
    use std::io::{BufRead, Write};
    let identity = || screen_identity("RDR2.exe").map_err(|e| e.to_string());
    let launch = identity()?;
    capture::follow(launch.0);
    let mut out = std::io::stdout().lock();
    let error = |e: std::io::Error| e.to_string();
    for line in std::io::stdin().lock().lines() {
        if line.map_err(error)? != "observe" || identity()? != launch {
            return Err("unexpected request or changed game launch".into());
        }
        let response = if let Some(((x, y), (width, height))) = capture::game_client_rect() {
            let frame = capture::game_window(1920)?;
            if frame.is_blank() || !capture::game_in_front() {
                return Err("blank picture or lost game focus".into());
            }
            serde_json::json!({"rect":[x,y,width,height],"jpeg":frame::base64(&frame.to_jpeg(90))})
        } else {
            serde_json::Value::Null
        };
        writeln!(out, "{response}").map_err(error)?;
        out.flush().map_err(error)?;
    }
    Ok(())
}
#[cfg(windows)]
mod guard_hook;
#[cfg(windows)]
mod harvest;
#[cfg(windows)]
mod live;
#[cfg(windows)]
mod player;
#[cfg(windows)]
mod sampler;
#[cfg(any(windows, test))]
mod unwind_bounds;
#[cfg(windows)]
mod watch;
pub mod watch_promote;
#[cfg(windows)]
mod wgc;
#[cfg(windows)]
pub use harvest::{
    copy_main_module, copy_main_module_with_holes, read_own_data, AddressDbSummary, HarvestOptions,
    HarvestSummary, Harvester, LiveRegistriesSummary,
};
#[cfg(windows)]
pub use live::{LiveServer, SessionLink};
#[cfg(windows)]
pub use player::{PlayOptions, PlayOutcome, Player};
#[cfg(windows)]
pub use sampler::{EventSink, Recorder, RecorderConfig, RecorderStats};
pub use watch_promote::{
    promote_watchpoint_hit, WatchpointObservation, WatchpointObservationBatch,
    WATCHPOINT_OBSERVATION_SCHEMA,
};

/// Collects samples into windows and writes each window when it closes.
#[derive(Debug)]
pub struct Aggregator {
    window_ms: u64,
    start: u64,
    samples: u32,
    counts: HashMap<u32, u32>,
    leaf: HashMap<u32, u32>,
    seen: Vec<u32>,
    windows_written: u64,
}

impl Aggregator {
    /// A new aggregator for windows of `window_ms` starting at time 0.
    #[must_use]
    pub fn new(window_ms: u32) -> Self {
        Self {
            window_ms: u64::from(window_ms.max(1)),
            start: 0,
            samples: 0,
            counts: HashMap::new(),
            leaf: HashMap::new(),
            seen: Vec::with_capacity(64),
            windows_written: 0,
        }
    }

    /// Adds one stack sample: the function starts found on it, innermost first. Every
    /// function counts toward the stack counts (once, even when recursion puts it on the
    /// stack twice); the first one also counts toward the leaf counts.
    pub fn add_stack(&mut self, functions: &[u32]) {
        self.samples = self.samples.saturating_add(1);
        if let Some(&f) = functions.first() {
            *self.leaf.entry(f).or_default() += 1;
        }
        self.seen.clear();
        for &f in functions {
            if !self.seen.contains(&f) {
                self.seen.push(f);
                *self.counts.entry(f).or_default() += 1;
            }
        }
    }

    /// Closes every window that ended before `now_ms` and writes it. Empty windows in a
    /// gap are skipped.
    ///
    /// # Errors
    /// The writer failed.
    pub fn roll<W: Write>(&mut self, now_ms: u64, out: &mut TraceWriter<W>) -> io::Result<()> {
        if now_ms < self.start + self.window_ms {
            return Ok(());
        }
        self.flush(out)?;
        self.start = now_ms - (now_ms - self.start) % self.window_ms;
        Ok(())
    }

    /// Writes the current window if it holds anything.
    ///
    /// # Errors
    /// The writer failed.
    pub fn flush<W: Write>(&mut self, out: &mut TraceWriter<W>) -> io::Result<()> {
        if self.samples > 0 {
            let mut hits: Vec<(u32, u32)> = self.counts.drain().collect();
            let mut leaf: Vec<(u32, u32)> = self.leaf.drain().collect();
            out.window_with_leaf(self.start, self.samples, &mut hits, &mut leaf)?;
            self.windows_written += 1;
        }
        self.samples = 0;
        self.counts.clear();
        self.leaf.clear();
        Ok(())
    }

    /// Windows written so far.
    #[must_use]
    pub const fn windows_written(&self) -> u64 {
        self.windows_written
    }
}

/// Turns polled key states into press and release records.
#[derive(Debug, Clone)]
pub struct KeyTracker {
    down: [bool; 256],
}

impl Default for KeyTracker {
    fn default() -> Self {
        Self { down: [false; 256] }
    }
}

impl KeyTracker {
    /// Feeds the current state of every key (`is_down(vk)` for 1..=254) and returns the
    /// changes since the last call, as `(key, down)`.
    pub fn poll(&mut self, mut is_down: impl FnMut(u32) -> bool) -> Vec<(u32, bool)> {
        let mut changes = Vec::new();
        for vk in 1u32..=254 {
            let now = is_down(vk);
            let slot = &mut self.down[vk as usize];
            if now != *slot {
                *slot = now;
                changes.push((vk, now));
            }
        }
        changes
    }

    /// Releases every key that is down (when the game loses focus) and returns the
    /// releases.
    pub fn release_all(&mut self) -> Vec<(u32, bool)> {
        let mut changes = Vec::new();
        for (vk, d) in self.down.iter_mut().enumerate() {
            if *d {
                *d = false;
                changes.push((vk as u32, false));
            }
        }
        changes
    }
}

/// Moves a value that points into the copied part of a stack (`[orig_lo, orig_lo +
/// len)`) to the same place in the copy at `copy_lo`. Other values are returned as they
/// are.
#[must_use]
pub const fn rebase(value: u64, orig_lo: u64, len: u64, copy_lo: u64) -> u64 {
    if value >= orig_lo && value - orig_lo < len {
        copy_lo + (value - orig_lo)
    } else {
        value
    }
}
