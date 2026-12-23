//! Crashwatch: a crash dump and report for every fatal fault, with the owner named.
//!
//! A framework starts a [`Session`] early in its bootstrap (Stage 0). The session maps a
//! shared-memory block, spawns the watcher executable with `CREATE_NO_WINDOW`, installs
//! this crate's [`FaultHooks`](crate::FaultHooks) and an unhandled-exception filter.
//! When a guarded call faults fatally, or anything reaches the unhandled-exception
//! filter, the host signals the watcher and waits. The watcher writes a minidump of the
//! host with `MiniDumpWriteDump` and packs `crash_report_<unix ms>.zip`:
//!
//! - `crash.dmp`: the minidump (`MiniDumpNormal`).
//! - `attribution.json`: [`CrashStatus`], the framework's label for it, owner, site,
//!   exception code and address, thread id.
//! - one file per named snapshot the framework keeps current (see
//!   [`Session::set_snapshot`]), such as `load_order.json`.
//! - `recent_logs.jsonl`: the last [`RING_BUFFER_CAPACITY`] log lines.
//!
//! The dump is taken from inside the guard's exception filter, before any handler of
//! the game's runs, because some games (Cyberpunk 2077) replace the unhandled-exception
//! filter and catch faults in their own `__try` around the render loop.
//!
//! Such a game may survive a fault and crash later for another reason, so the watcher
//! stays for the next one. A dump holds the game up while it is written, so a guarded
//! fault that comes back gets no second report, and at most four different ones get a
//! report. A crash that reaches the unhandled-exception filter gets its own, up to eight
//! of them.
//!
//! # What the framework supplies
//!
//! - **The watcher's file name** ([`Config::watcher_exe`]), so two frameworks in one game
//!   never run each other's watcher. A framework builds it as a three-line binary that
//!   calls [`watcher::run`]; `sledgehammer-crashwatch.exe` is this crate's own.
//! - **An attributor** ([`Config::attributor`]), called on the crash path to name the
//!   owner of a fault: a guarded call's owner can be refined, and an unhandled fault can
//!   be pinned on the module that contains the faulting address.
//! - **Status labels** ([`Config::status_label`]): Sledgehammer reports a
//!   [`CrashStatus`], never a framework's error code. The label function maps each status
//!   to the code the framework shows its users.
//!
//! # Clean room
//!
//! A crash report from a real game contains part of the game's memory. It stays on the
//! player's machine or goes privately to a mod's author; it is never attached to a public
//! issue, pull request or CI run (see `CLEAN_ROOM.md`).

mod shm;
pub mod watcher;

#[cfg(windows)]
#[allow(unsafe_code)] // FFI module: every block carries a SAFETY note.
mod host;

use std::ffi::CStr;
use std::path::PathBuf;

pub use shm::{
    fit_json_array, pack_crash_report_zip, pack_crash_report_zip_with_dir, CrashAttribution,
    CrashBundleData, CrashSharedMemory, LogRingSlot, SnapshotError, SnapshotSlot,
    ATTRIBUTION_NAME_BYTES, CRASH_SHM_MAGIC, RING_BUFFER_CAPACITY, RING_SLOT_BYTES, SNAPSHOT_BYTES,
    SNAPSHOT_NAME_BYTES, SNAPSHOT_SLOTS, STATUS_LABEL_BYTES, WATCHER_STATE_DEAD,
    WATCHER_STATE_PENDING, WATCHER_STATE_READY,
};

#[cfg(windows)]
pub use host::{Session, StartError};

/// This crate's own watcher executable.
pub const DEFAULT_WATCHER_EXE: &str = "sledgehammer-crashwatch.exe";

/// What crashwatch saw. Frameworks map each status to their own code with
/// [`Config::status_label`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrashStatus {
    /// Nothing recorded yet.
    None = 0,
    /// A guarded call faulted; the owner is the guard's (or the attributor's).
    GuardedFault = 1,
    /// A fault reached the unhandled-exception filter outside any guarded call.
    UnhandledFault = 2,
    /// A guarded fault was handled outside its owner, so its attribution was dropped.
    AttributionCleared = 3,
    /// The watcher could not be found or started, so no dumps will be written.
    WatcherUnavailable = 4,
}

impl CrashStatus {
    /// The stable machine name, used in `attribution.json` and log lines.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::GuardedFault => "guarded_fault",
            Self::UnhandledFault => "unhandled_fault",
            Self::AttributionCleared => "attribution_cleared",
            Self::WatcherUnavailable => "watcher_unavailable",
        }
    }

    /// The status stored as `v` in shared memory; unknown values read as `None`.
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::GuardedFault,
            2 => Self::UnhandledFault,
            3 => Self::AttributionCleared,
            4 => Self::WatcherUnavailable,
            _ => Self::None,
        }
    }
}

/// The fault an [`Attributor`] is asked about.
#[derive(Debug, Clone, Copy)]
pub struct FaultContext<'a> {
    /// The guard's owner and site, or `None` for a fault outside any guarded call.
    pub guarded: Option<(&'a CStr, &'a CStr)>,
    /// The raw exception code.
    pub exception_code: u32,
    /// The faulting instruction address.
    pub exception_address: usize,
    /// The faulting thread.
    pub thread_id: u32,
}

/// The owner and site crashwatch will record. An [`Attributor`] may change either.
/// Both are fixed buffers, so setting them never allocates; longer names are cut at a
/// character boundary.
#[derive(Debug)]
pub struct Attribution {
    owner: FixedStr<ATTRIBUTION_NAME_BYTES>,
    site: FixedStr<ATTRIBUTION_NAME_BYTES>,
}

impl Attribution {
    fn new(owner: &str, site: &str) -> Self {
        let mut a = Self {
            owner: FixedStr::new(),
            site: FixedStr::new(),
        };
        a.set_owner(owner);
        a.set_site(site);
        a
    }

    /// The owner to record (default: the guard's owner, or `"unknown"`).
    #[must_use]
    pub fn owner(&self) -> &str {
        self.owner.as_str()
    }

    /// The site to record (default: the guard's site, or `"unhandled"`).
    #[must_use]
    pub fn site(&self) -> &str {
        self.site.as_str()
    }

    /// Replaces the owner.
    pub fn set_owner(&mut self, owner: &str) {
        self.owner.set(owner);
    }

    /// Replaces the site.
    pub fn set_site(&mut self, site: &str) {
        self.site.set(site);
    }
}

/// Names the owner of a fault. Called on the crash path, inside an exception filter, so
/// it follows the crate's crash-path rules: no allocation, no locks, no panics.
pub type Attributor = fn(&FaultContext<'_>, &mut Attribution);

/// Maps a [`CrashStatus`] to the code a framework shows its users. Called on the crash
/// path; return a constant. Labels longer than [`STATUS_LABEL_BYTES`] are cut.
pub type StatusLabel = fn(CrashStatus) -> &'static str;

/// How a framework sets up crashwatch.
#[derive(Debug, Clone)]
pub struct Config {
    /// Prefix for the session's kernel object names (`Local\<name>CrashShm_<pid>_<nonce>`).
    /// ASCII letters and digits; for example `"FableExt"`.
    pub name: &'static str,
    /// The watcher's file name, such as `"fablex-crashwatch.exe"`.
    pub watcher_exe: &'static str,
    /// Folders searched for the watcher after the folder of the module that links this
    /// crate (the framework's core DLL), and before the game EXE's folder.
    pub search_dirs: Vec<PathBuf>,
    /// Where crash reports are written. Created when the watcher starts.
    pub crash_dir: PathBuf,
    /// Maps statuses to the framework's codes. Default: [`CrashStatus::as_str`].
    pub status_label: StatusLabel,
    /// Names the owner of a fault. Default: none (the guard's owner, or `"unknown"`).
    pub attributor: Option<Attributor>,
}

impl Config {
    /// A configuration with this crate's watcher and default labels.
    #[must_use]
    pub fn new(crash_dir: impl Into<PathBuf>) -> Self {
        Self {
            name: "Sledgehammer",
            watcher_exe: DEFAULT_WATCHER_EXE,
            search_dirs: Vec::new(),
            crash_dir: crash_dir.into(),
            status_label: CrashStatus::as_str,
            attributor: None,
        }
    }
}

/// A string in a fixed buffer, for crash paths.
#[derive(Debug)]
struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStr<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn set(&mut self, s: &str) {
        let mut end = s.len().min(N);
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        self.buf[..end].copy_from_slice(&s.as_bytes()[..end]);
        self.len = end;
    }

    fn as_str(&self) -> &str {
        // `set` only ever stores whole UTF-8 characters.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// The owner and site crashwatch records for a fault before the attributor runs, and
/// after it if there is one. Shared by the host's crash paths and the tests.
#[cfg_attr(not(windows), allow(dead_code))]
fn attribute(ctx: &FaultContext<'_>, attributor: Option<Attributor>) -> Attribution {
    let mut a = match ctx.guarded {
        Some((owner, site)) => Attribution::new(
            owner.to_str().unwrap_or("unknown"),
            site.to_str().unwrap_or("unknown"),
        ),
        None => Attribution::new("unknown", "unhandled"),
    };
    if let Some(f) = attributor {
        f(ctx, &mut a);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_round_trips_through_u32() {
        for s in [
            CrashStatus::None,
            CrashStatus::GuardedFault,
            CrashStatus::UnhandledFault,
            CrashStatus::AttributionCleared,
            CrashStatus::WatcherUnavailable,
        ] {
            assert_eq!(CrashStatus::from_u32(s as u32), s);
            assert!(s.as_str().len() <= STATUS_LABEL_BYTES);
        }
        assert_eq!(CrashStatus::from_u32(99), CrashStatus::None);
    }

    fn ctx(guarded: Option<(&'static CStr, &'static CStr)>) -> FaultContext<'static> {
        FaultContext {
            guarded,
            exception_code: 0xC000_0005,
            exception_address: 0x1000,
            thread_id: 1,
        }
    }

    #[test]
    fn default_attribution_uses_the_guard_or_unknown() {
        let a = attribute(&ctx(Some((c"mod_a", c"on_tick"))), None);
        assert_eq!((a.owner(), a.site()), ("mod_a", "on_tick"));
        let a = attribute(&ctx(None), None);
        assert_eq!((a.owner(), a.site()), ("unknown", "unhandled"));
    }

    #[test]
    fn attributor_can_rename_owner_and_site() {
        fn by_address(ctx: &FaultContext<'_>, a: &mut Attribution) {
            if ctx.guarded.is_none() && ctx.exception_address == 0x1000 {
                a.set_owner("plugin_at_0x1000");
            }
            if a.site() == "on_tick" {
                a.set_site("tick");
            }
        }
        let a = attribute(&ctx(None), Some(by_address));
        assert_eq!((a.owner(), a.site()), ("plugin_at_0x1000", "unhandled"));
        let a = attribute(&ctx(Some((c"mod_a", c"on_tick"))), Some(by_address));
        assert_eq!((a.owner(), a.site()), ("mod_a", "tick"));
    }

    #[test]
    fn long_names_are_cut_on_a_char_boundary() {
        let mut a = Attribution::new("", "");
        a.set_owner(&"é".repeat(ATTRIBUTION_NAME_BYTES));
        assert!(a.owner().len() <= ATTRIBUTION_NAME_BYTES);
        assert!(a.owner().chars().all(|c| c == 'é'));
    }
}
