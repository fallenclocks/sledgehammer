//! Labels from the operating system: a tap on the framework's file hooks that notes
//! when the game writes or reads a file under its save folder, with the call path of
//! the thread that did it. Developer-only.
//!
//! [`OsEventTap`] (Windows) wraps the framework's [`RedirectPolicy`]: on every open it
//! classifies the path ([`SaveFolders`]), captures the calling thread's return
//! addresses into a buffer allocated up front ([`EventRing`]), and then hands the open
//! to the framework's policy unchanged. It changes no game code and redirects nothing
//! itself. At the end of a session [`OsEventTap::write`] maps the addresses to the
//! game module's functions and writes a `sledgehammer.os-events/1` document, which
//! [`sledgehammer_discover::lifecycle`] ranks.
//!
//! The hot path allocates nothing and takes no lock: classification compares the
//! path in place, and each ring slot is a set of atomics written under a sequence
//! number, so a slot being overwritten while it is read is skipped, never torn.
//!
//! [`RedirectPolicy`]: sledgehammer_io::files::RedirectPolicy

use std::sync::atomic::{AtomicU64, Ordering};

use sledgehammer_discover::lifecycle::EventKind;
use sledgehammer_io::files::OpenAccess;

/// The most return addresses kept per event.
pub const MAX_FRAMES: usize = 48;

/// Folders whose files are saves, matched by path prefix without allocating.
#[derive(Debug, Clone, Default)]
pub struct SaveFolders {
    /// Normalized folder paths, each ending in `\`.
    keys: Vec<Vec<u16>>,
}

/// Lower-case ASCII, `/` as `\`. Other units are kept as they are.
fn fold(u: u16) -> u16 {
    match u {
        0x2F => 0x5C,
        0x41..=0x5A => u + 0x20,
        _ => u,
    }
}

/// `\\?\` and `\??\` prefixes say nothing about where a file is.
fn strip_prefix(path: &[u16]) -> &[u16] {
    const VERBATIM: [u16; 4] = [0x5C, 0x5C, 0x3F, 0x5C]; // \\?\
    const NT: [u16; 4] = [0x5C, 0x3F, 0x3F, 0x5C]; // \??\
    match path.split_first_chunk::<4>() {
        Some((lead, rest)) if [VERBATIM, NT].contains(&lead.map(fold)) => rest,
        _ => path,
    }
}

impl SaveFolders {
    /// Save folders from absolute paths. Empty strings are ignored.
    #[must_use]
    pub fn new<I, S>(folders: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut keys = Vec::new();
        for f in folders {
            let units: Vec<u16> = f.as_ref().encode_utf16().collect();
            let mut key: Vec<u16> = strip_prefix(&units).iter().map(|&u| fold(u)).collect();
            while key.len() > 1 && key.ends_with(&[0x5C, 0x5C]) {
                key.pop();
            }
            if key.is_empty() {
                continue;
            }
            if key.last() != Some(&0x5C) {
                key.push(0x5C);
            }
            keys.push(key);
        }
        Self { keys }
    }

    /// Whether any folder is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Whether `path` (UTF-16, as the game passed it) is inside one of the folders.
    /// Relative paths never match: a game that saves by relative path is not seen.
    #[must_use]
    pub fn contains(&self, path: &[u16]) -> bool {
        let path = strip_prefix(path);
        self.keys
            .iter()
            .any(|key| path.len() > key.len() && key.iter().zip(path).all(|(&k, &p)| k == fold(p)))
    }

    /// What an open is: a write in a save folder is a save, a read there is a load,
    /// and anything else (including opens that neither read nor write the data) is
    /// a control.
    #[must_use]
    pub fn classify(&self, path: &[u16], access: OpenAccess) -> EventKind {
        if !self.contains(path) {
            EventKind::Other
        } else if access.writes() {
            EventKind::Save
        } else if access.reads() {
            EventKind::Load
        } else {
            EventKind::Other
        }
    }
}

/// One event as captured: kind, time and raw return addresses, innermost first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    /// What happened.
    pub kind: EventKind,
    /// Milliseconds since the tap started.
    pub t_ms: u64,
    /// Return addresses, innermost first.
    pub frames: Vec<u64>,
}

fn kind_code(kind: EventKind) -> u64 {
    match kind {
        EventKind::Save => 1,
        EventKind::Load => 2,
        EventKind::Other => 3,
    }
}

fn code_kind(code: u64) -> Option<EventKind> {
    match code {
        1 => Some(EventKind::Save),
        2 => Some(EventKind::Load),
        3 => Some(EventKind::Other),
        _ => None,
    }
}

/// A fixed ring of events, written by any thread without a lock or an allocation.
///
/// Each push claims the next slot; once the ring is full the oldest slots are
/// overwritten and counted as dropped. Each slot carries a sequence number that is
/// odd while it is written, so [`EventRing::snapshot`] skips a slot caught mid-write.
#[derive(Debug)]
pub struct EventRing {
    capacity: usize,
    next: AtomicU64,
    lost: AtomicU64,
    /// Per slot: sequence (odd while writing).
    seq: Box<[AtomicU64]>,
    /// Per slot: kind code | frame count << 8.
    meta: Box<[AtomicU64]>,
    /// Per slot: milliseconds.
    time: Box<[AtomicU64]>,
    /// Per slot: [`MAX_FRAMES`] addresses.
    frames: Box<[AtomicU64]>,
}

fn atomics(n: usize) -> Box<[AtomicU64]> {
    (0..n).map(|_| AtomicU64::new(0)).collect()
}

impl EventRing {
    /// A ring of `capacity` slots (at least 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            next: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            seq: atomics(capacity),
            meta: atomics(capacity),
            time: atomics(capacity),
            frames: atomics(capacity * MAX_FRAMES),
        }
    }

    /// Records one event. Frames past [`MAX_FRAMES`] are cut.
    pub fn push(&self, kind: EventKind, t_ms: u64, frames: &[u64]) {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let slot = usize::try_from(n % self.capacity as u64).unwrap_or(0);
        let seq = &self.seq[slot];
        // Odd: being written. A writer that laps the ring onto a slot still being
        // written gives up its event rather than wait.
        let start = seq.load(Ordering::Acquire);
        if start % 2 == 1
            || seq
                .compare_exchange(start, start + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let len = frames.len().min(MAX_FRAMES);
        let base = slot * MAX_FRAMES;
        for (i, &f) in frames.iter().take(len).enumerate() {
            self.frames[base + i].store(f, Ordering::Relaxed);
        }
        self.time[slot].store(t_ms, Ordering::Relaxed);
        self.meta[slot].store(kind_code(kind) | (len as u64) << 8, Ordering::Relaxed);
        seq.store(start + 2, Ordering::Release);
    }

    /// Events pushed so far, kept or not.
    #[must_use]
    pub fn pushed(&self) -> u64 {
        self.next.load(Ordering::Acquire)
    }

    /// Events not kept: overwritten because the ring was full, or given up because
    /// their slot was still being written.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.pushed().saturating_sub(self.capacity as u64) + self.lost.load(Ordering::Relaxed)
    }

    /// The events still in the ring, oldest first. Slots being written are skipped.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RawEvent> {
        let mut out = Vec::new();
        for slot in 0..self.capacity {
            let before = self.seq[slot].load(Ordering::Acquire);
            if before == 0 || before % 2 == 1 {
                continue;
            }
            let meta = self.meta[slot].load(Ordering::Relaxed);
            let t_ms = self.time[slot].load(Ordering::Relaxed);
            let len = usize::try_from(meta >> 8).unwrap_or(0).min(MAX_FRAMES);
            let base = slot * MAX_FRAMES;
            let frames: Vec<u64> = (0..len)
                .map(|i| self.frames[base + i].load(Ordering::Relaxed))
                .collect();
            std::sync::atomic::fence(Ordering::Acquire);
            if self.seq[slot].load(Ordering::Relaxed) != before {
                continue;
            }
            if let Some(kind) = code_kind(meta & 0xFF) {
                out.push(RawEvent { kind, t_ms, frames });
            }
        }
        out.sort_by_key(|e| e.t_ms);
        out
    }
}

/// Turns raw return addresses into the game module's function starts, innermost
/// first, with `function_of` mapping an address to the start RVA of the function
/// that contains it. A return address points after its call, so the byte before it
/// is looked up. Addresses outside the game module are dropped.
pub fn to_paths(
    raw: &[RawEvent],
    function_of: impl Fn(u64) -> Option<u32>,
) -> Vec<sledgehammer_discover::lifecycle::OsEvent> {
    raw.iter()
        .map(|e| sledgehammer_discover::lifecycle::OsEvent {
            kind: e.kind,
            t_ms: e.t_ms,
            path: e
                .frames
                .iter()
                .filter_map(|&pc| function_of(pc.saturating_sub(1)))
                .collect(),
        })
        .collect()
}

#[cfg(windows)]
pub use tap::OsEventTap;

#[cfg(windows)]
#[allow(unsafe_code)] // Capturing the calling thread's return addresses is FFI.
mod tap {
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use sledgehammer_discover::lifecycle::{EventKind, OsEvents};
    use sledgehammer_io::files::{OpenRequest, RedirectPolicy, WidePath};
    use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;

    use super::{to_paths, EventRing, SaveFolders, MAX_FRAMES};
    use crate::sampler::Module;

    /// Wraps the framework's file policy and notes saves, loads and other opens with
    /// their call paths. See the [module docs](super).
    pub struct OsEventTap {
        inner: Arc<dyn RedirectPolicy>,
        folders: SaveFolders,
        events: EventRing,
        other: EventRing,
        start: Instant,
        armed: AtomicBool,
    }

    impl OsEventTap {
        /// A tap in front of `inner`. Saves and loads count only after [`arm`](Self::arm)
        /// (the first frame): opens in a save folder before that are not recorded at
        /// all, since the game finding its files is neither a save nor a control.
        #[must_use]
        pub fn new(inner: Arc<dyn RedirectPolicy>, folders: SaveFolders) -> Self {
            Self {
                inner,
                folders,
                events: EventRing::new(1024),
                other: EventRing::new(4096),
                start: Instant::now(),
                armed: AtomicBool::new(false),
            }
        }

        /// From now on, opens in a save folder count as saves and loads.
        pub fn arm(&self) {
            self.armed.store(true, Ordering::Release);
        }

        /// Saves and loads seen, and other opens seen, so far.
        #[must_use]
        pub fn counts(&self) -> (u64, u64) {
            (self.events.pushed(), self.other.pushed())
        }

        /// Maps every kept event to the game module's functions and writes the
        /// `sledgehammer.os-events/1` document to `out`.
        ///
        /// # Errors
        ///
        /// The game module cannot be read, or the file cannot be written.
        pub fn write(&self, out: &Path, exe_sha256: Option<String>) -> io::Result<OsEvents> {
            let module = Module::current()?;
            let mut raw = self.events.snapshot();
            raw.extend(self.other.snapshot());
            raw.sort_by_key(|e| e.t_ms);
            let mut doc = OsEvents::new(exe_sha256);
            doc.events = to_paths(&raw, |pc| module.function_of(pc));
            doc.dropped.insert(EventKind::Other, self.other.dropped());
            let ev_dropped = self.events.dropped();
            if ev_dropped > 0 {
                doc.dropped.insert(EventKind::Save, ev_dropped);
            }
            let bytes = serde_json::to_vec(&doc).map_err(io::Error::other)?;
            if let Some(dir) = out.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(out, bytes)?;
            Ok(doc)
        }
    }

    impl RedirectPolicy for OsEventTap {
        fn redirect(&self, request: &OpenRequest<'_>, open: &mut dyn FnMut(WidePath<'_>)) {
            let kind = self.folders.classify(request.path(), request.access());
            if kind != EventKind::Other && !self.armed.load(Ordering::Acquire) {
                // Start-up: the game finding its saves is neither a save nor a load,
                // and must not make the save code look like a control either.
                self.inner.redirect(request, open);
                return;
            }
            let mut frames = [std::ptr::null_mut::<c_void>(); MAX_FRAMES];
            // SAFETY: Writes at most MAX_FRAMES pointers into the stack buffer; skips
            // this frame. The hash output is optional and null.
            let n = unsafe {
                RtlCaptureStackBackTrace(
                    1,
                    MAX_FRAMES as u32,
                    frames.as_mut_ptr(),
                    std::ptr::null_mut(),
                )
            };
            let mut addrs = [0u64; MAX_FRAMES];
            for (dst, src) in addrs.iter_mut().zip(frames.iter().take(usize::from(n))) {
                *dst = *src as u64;
            }
            let t_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let ring = if kind == EventKind::Other {
                &self.other
            } else {
                &self.events
            };
            ring.push(kind, t_ms, &addrs[..usize::from(n)]);
            self.inner.redirect(request, open);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    const WRITE: OpenAccess = OpenAccess {
        desired_access: 0x4000_0000,
        creation_disposition: 2,
    };

    #[test]
    fn save_folders_match_by_prefix_in_any_spelling() {
        let f = SaveFolders::new([r"C:\Users\me\Documents\My Game\Saves", ""]);
        assert!(!f.is_empty());
        for p in [
            r"C:\Users\me\Documents\My Game\Saves\slot1.sav",
            r"c:/users/ME/documents/my game/saves/slot1.sav",
            r"\\?\C:\Users\me\Documents\My Game\Saves\sub\slot1.sav",
        ] {
            assert!(f.contains(&w(p)), "{p}");
        }
        for p in [
            r"C:\Users\me\Documents\My Game\Saves",
            r"C:\Users\me\Documents\My Game\SavesOld\slot1.sav",
            r"Saves\slot1.sav",
            r"C:\Games\log.txt",
        ] {
            assert!(!f.contains(&w(p)), "{p}");
        }
        assert!(SaveFolders::new(["", ""]).is_empty());
        assert!(SaveFolders::new([r"D:\saves\"]).contains(&w(r"d:\SAVES\a")));
    }

    #[test]
    fn writes_are_saves_reads_are_loads_and_the_rest_is_control() {
        let f = SaveFolders::new([r"C:\g\saves"]);
        let save = w(r"C:\g\saves\a.sav");
        assert_eq!(f.classify(&save, WRITE), EventKind::Save);
        assert_eq!(f.classify(&save, OpenAccess::READ_ONLY), EventKind::Load);
        let attrs = OpenAccess {
            desired_access: 0x80,
            creation_disposition: 3,
        };
        assert_eq!(f.classify(&save, attrs), EventKind::Other);
        assert_eq!(f.classify(&w(r"C:\g\log.txt"), WRITE), EventKind::Other);
    }

    #[test]
    fn the_ring_keeps_the_newest_events_and_counts_the_rest() {
        let r = EventRing::new(3);
        assert!(r.snapshot().is_empty());
        for i in 0..5u64 {
            r.push(EventKind::Save, i, &[0x1000 + i, 0x2000]);
        }
        assert_eq!((r.pushed(), r.dropped()), (5, 2));
        let got = r.snapshot();
        assert_eq!(got.iter().map(|e| e.t_ms).collect::<Vec<_>>(), [2, 3, 4]);
        assert_eq!(got[0].frames, [0x1002, 0x2000]);
        let long: Vec<u64> = (0..100).collect();
        r.push(EventKind::Other, 9, &long);
        let last = r.snapshot().into_iter().find(|e| e.t_ms == 9).unwrap();
        assert_eq!(last.frames.len(), MAX_FRAMES);
        assert_eq!(last.kind, EventKind::Other);
    }

    #[test]
    fn many_threads_push_without_tearing() {
        let r = std::sync::Arc::new(EventRing::new(64));
        let handles: Vec<_> = (0..8u64)
            .map(|t| {
                let r = r.clone();
                std::thread::spawn(move || {
                    for i in 0..500u64 {
                        let frames = [t, t, t, t];
                        r.push(EventKind::Save, i, &frames);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(r.pushed(), 4000);
        for e in r.snapshot() {
            // Every frame of a kept event came from the same writer.
            assert!(e.frames.iter().all(|&f| f == e.frames[0]), "{e:?}");
        }
    }

    #[test]
    fn paths_keep_only_game_functions_and_look_before_the_return_address() {
        let raw = [RawEvent {
            kind: EventKind::Save,
            t_ms: 7,
            frames: vec![0x7FF0_0000, 0x1401, 0x2000, 0x3010],
        }];
        // Functions at 0x1000..0x2000 and 0x2000..0x3000 in a module at 0.
        let f = |pc: u64| match pc {
            0x1000..=0x1FFF => Some(0x1000),
            0x2000..=0x2FFF => Some(0x2000),
            _ => None,
        };
        let got = to_paths(&raw, f);
        // 0x2000 is a return address just past a call at the end of 0x1000's body.
        assert_eq!(got[0].path, [0x1000, 0x1000]);
        assert_eq!((got[0].kind, got[0].t_ms), (EventKind::Save, 7));
    }
}
