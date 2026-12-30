//! Screenshots of a recording: pictures of the game window saved next to the trace,
//! each with a line in the run's `visual.jsonl` (see
//! [`sledgehammer_trace::companion`]), on the trace's clock.
//!
//! A picture is taken only when something asks for one: a `screenshot` step of a play
//! script, or a request over the live link during an AI-run session. Pictures show the
//! game, so they stay in the run folder on the developer's PC like every other
//! per-build file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;
use sledgehammer_trace::companion::{GapReason, Keep, VisualRecord};
use sledgehammer_trace::script::shot_label_ok;

use crate::frame::{base64, distance, Frame};

/// Folder of the pictures, inside the run folder.
pub const FRAMES_DIR: &str = "frames";
/// Most pictures one recording keeps.
pub const MAX_SHOTS: u32 = 5000;
/// Most bytes of pictures one recording keeps.
pub const MAX_SHOT_BYTES: u64 = 1 << 30;
/// Longest side of a picture unless the request says otherwise: enough to read a
/// game's interface, small enough to send to a model every few seconds.
pub const DEFAULT_MAX_SIDE: u32 = 1280;
/// The range a request may ask for.
pub const MAX_SIDE_RANGE: std::ops::RangeInclusive<u32> = 320..=3840;
/// JPEG quality unless the request says otherwise.
pub const DEFAULT_QUALITY: u8 = 85;

/// One saved picture.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Shot {
    /// File relative to the run folder, with forward slashes.
    pub file: String,
    /// The same file as a full path on this PC.
    pub path: String,
    /// When the picture was taken, in milliseconds on the trace clock.
    pub t_ms: u64,
    /// Width of the picture.
    pub width: u32,
    /// Height of the picture.
    pub height: u32,
    /// Size of the file.
    pub bytes: u64,
    /// The picture is one flat colour: a black screen, or a window the capture cannot
    /// see (exclusive full screen).
    pub blank: bool,
    /// Layout fingerprint, 16 hex digits (see [`Frame::fingerprint`]).
    pub fingerprint: String,
    /// How many of the fingerprint's 64 bits differ from the picture before (a few:
    /// the same screen; about half: another screen). `None` for the first picture.
    pub changed_bits: Option<u32>,
    /// The JPEG file as base64, when the request asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jpeg_base64: Option<String>,
    /// Which Windows capture backend produced the pixels (`"wgc"` or `"gdi"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_backend: Option<String>,
    /// Horizontal fill ratio (`0.0..=1.0`) when `crop` was requested, useful for tracking
    /// unlabeled HUD health/stamina/mana bars.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill_ratio: Option<f64>,
    /// The picture's `96x60` brightness grid as hex, when the request asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumb: Option<String>,
}

struct Inner {
    count: u32,
    bytes: u64,
    last: Option<u64>,
    budget_noted: bool,
}

/// Takes and stores the pictures of one recording.
pub struct Shooter {
    dir: PathBuf,
    session: String,
    started: Instant,
    /// Most pictures, and most bytes of them.
    room: (u32, u64),
    inner: Mutex<Inner>,
}

impl Shooter {
    /// Pictures go to `dir/frames/`, their lines to `dir/visual.jsonl`. `session` is the
    /// trace's file stem and `started` the moment of the trace's time zero.
    #[must_use]
    pub fn new(dir: PathBuf, session: &str, started: Instant) -> Self {
        Self {
            dir,
            session: session.to_owned(),
            started,
            room: (MAX_SHOTS, MAX_SHOT_BYTES),
            inner: Mutex::new(Inner {
                count: 0,
                bytes: 0,
                last: None,
                budget_noted: false,
            }),
        }
    }

    /// Keeps so many pictures, and so many bytes of them, instead of the usual.
    #[must_use]
    pub const fn with_room(mut self, room: (u32, u64)) -> Self {
        self.room = room;
        self
    }

    /// Now, in milliseconds on the trace clock.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn line(&self, record: &VisualRecord) -> Result<(), String> {
        let mut text = serde_json::to_string(record).map_err(|e| e.to_string())?;
        text.push('\n');
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("visual.jsonl"))
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .map_err(|e| format!("visual.jsonl: {e}"))
    }

    /// Pictures stored so far.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.inner.lock().map_or(0, |i| i.count)
    }

    /// The budget gap has been recorded. Further captures would be wasted.
    #[cfg(windows)]
    pub(crate) fn exhausted(&self) -> bool {
        self.inner.lock().is_ok_and(|inner| inner.budget_noted)
    }

    /// The folder the pictures and `visual.jsonl` are in.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Stores a picture taken at `captured_ms` on the trace clock.
    ///
    /// # Errors
    /// A label that cannot be part of a file name, the budget of the recording is
    /// spent ([`MAX_SHOTS`], [`MAX_SHOT_BYTES`]), or the file cannot be written.
    pub fn store(
        &self,
        frame: &Frame,
        captured_ms: u64,
        label: &str,
        quality: u8,
        inline: bool,
    ) -> Result<Shot, String> {
        if !shot_label_ok(label) {
            return Err(format!(
                "screenshot label {label:?} must be 1 to 40 of a-z A-Z 0-9 . _ -"
            ));
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "the screenshot state is poisoned".to_owned())?;
        let jpeg = if inner.budget_noted || inner.count >= self.room.0 || inner.bytes >= self.room.1
        {
            None
        } else {
            let data = frame.to_jpeg(quality);
            (data.len() as u64 <= self.room.1 - inner.bytes).then_some(data)
        };
        let Some(jpeg) = jpeg else {
            if !inner.budget_noted {
                inner.budget_noted = true;
                let now = self.now_ms();
                let _ = self.line(&VisualRecord::Gap {
                    session: self.session.clone(),
                    from_ms: now,
                    to_ms: now,
                    reason: GapReason::Budget,
                });
            }
            return Err(format!(
                "this recording has its {} screenshots or {} MiB of them: no more are taken",
                self.room.0,
                self.room.1 >> 20
            ));
        };
        let file = format!(
            "{FRAMES_DIR}/{}-{:06}-{label}.jpg",
            self.session,
            inner.count + 1
        );
        let path = self.dir.join(&file);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(&path, &jpeg).map_err(|e| format!("{}: {e}", path.display()))?;
        self.line(&VisualRecord::Frame {
            session: self.session.clone(),
            captured_ms,
            written_ms: self.now_ms(),
            file: file.clone(),
            keep: Keep::Requested,
            game_window: true,
        })?;
        let fingerprint = frame.fingerprint();
        let changed_bits = inner.last.map(|last| distance(last, fingerprint));
        inner.last = Some(fingerprint);
        inner.count += 1;
        inner.bytes += jpeg.len() as u64;
        Ok(Shot {
            file,
            path: path.display().to_string(),
            t_ms: captured_ms,
            width: frame.width(),
            height: frame.height(),
            bytes: jpeg.len() as u64,
            blank: frame.is_blank(),
            fingerprint: format!("{fingerprint:016x}"),
            changed_bits,
            jpeg_base64: inline.then(|| base64(&jpeg)),
            capture_backend: None,
            fill_ratio: None,
            thumb: None,
        })
    }

    /// Takes a picture of the game window now and stores it. The window must be the
    /// one in front: nothing else on the screen is ever captured.
    ///
    /// # Errors
    /// The game window is not in front or is minimised, the capture failed, or
    /// [`Shooter::store`] refused.
    #[cfg(windows)]
    pub fn shoot(
        &self,
        label: &str,
        max_side: u32,
        quality: u8,
        inline: bool,
    ) -> Result<Shot, String> {
        self.shoot_cropped(label, max_side, quality, inline, None, false)
    }

    /// Like [`Shooter::shoot`], with an optional normalized `[x, y, w, h]` (`0..=1000`
    /// permille) native-resolution crop of the game client area.
    ///
    /// # Errors
    /// Invalid label or crop rectangle, the game window is not in front or is minimised,
    /// the capture failed, or [`Shooter::store`] refused.
    #[cfg(windows)]
    pub fn shoot_cropped(
        &self,
        label: &str,
        max_side: u32,
        quality: u8,
        inline: bool,
        crop: Option<[u16; 4]>,
        thumb: bool,
    ) -> Result<Shot, String> {
        if !shot_label_ok(label) {
            return Err(format!(
                "screenshot label {label:?} must be 1 to 40 of a-z A-Z 0-9 . _ -"
            ));
        }
        if let Some(c) = crop {
            crate::frame::validate_crop_norm(c)?;
        }
        let at = self.now_ms();
        let (frame, backend) = crate::capture::game_window_cropped(
            max_side.clamp(*MAX_SIDE_RANGE.start(), *MAX_SIDE_RANGE.end()),
            crop,
        )?;
        let mut shot = self.store(&frame, at, label, quality, inline)?;
        shot.capture_backend = Some(backend.to_owned());
        if crop.is_some() {
            shot.fill_ratio = Some(frame.bar_fill_ratio());
        }
        shot.thumb = thumb.then(|| frame.thumbnail().to_hex());
        Ok(shot)
    }
}

#[cfg(test)]
mod tests {
    use sledgehammer_trace::companion::read_visual;

    use super::*;

    fn frame(seed: u8) -> Frame {
        let (w, h) = (64u32, 36u32);
        let mut rgb = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let v = if seed == 0 { x * 4 } else { (w - x) * 4 };
                rgb.extend_from_slice(&[v as u8, (y * 7) as u8, seed]);
            }
        }
        Frame::new(w, h, rgb).unwrap()
    }

    #[test]
    fn a_stored_picture_is_a_file_and_a_line_the_companion_reader_accepts() {
        let dir = std::env::temp_dir().join(format!("sh-shots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let shooter = Shooter::new(dir.clone(), "abc123", Instant::now());

        let first = shooter
            .store(&frame(0), 1500, "map.open", 85, true)
            .unwrap();
        assert_eq!(first.file, "frames/abc123-000001-map.open.jpg");
        assert_eq!((first.width, first.height), (64, 36));
        assert_eq!(first.t_ms, 1500);
        assert!(!first.blank);
        assert_eq!(first.changed_bits, None);
        assert_eq!(first.fingerprint.len(), 16);
        let on_disk = std::fs::read(dir.join(&first.file)).unwrap();
        assert_eq!(on_disk.len() as u64, first.bytes);
        assert_eq!(&on_disk[..2], &[0xFF, 0xD8]);
        assert_eq!(
            first.jpeg_base64.as_deref(),
            Some(base64(&on_disk).as_str())
        );

        // The same screen again, then another one.
        let same = shooter.store(&frame(0), 2500, "idle", 85, false).unwrap();
        assert_eq!(same.changed_bits, Some(0));
        assert!(same.jpeg_base64.is_none());
        let other = shooter
            .store(&frame(1), 3500, "map.close", 85, false)
            .unwrap();
        assert!(other.changed_bits.unwrap() > 20, "{:?}", other.changed_bits);
        assert_eq!(shooter.count(), 3);

        // A label that could leave the folder is refused and nothing is written.
        for bad in ["", "../x", "a/b", "a b", ".x"] {
            assert!(
                shooter.store(&frame(0), 1, bad, 85, false).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(shooter.count(), 3);

        let visual = read_visual(&dir, "abc123");
        assert!(visual.refused.is_empty(), "{:?}", visual.refused);
        assert_eq!(visual.frames.len(), 3);
        assert!(visual
            .frames
            .iter()
            .all(|f| f.present && f.keep == Keep::Requested));
        assert_eq!(visual.frames[0].captured_ms, 1500);
        assert_eq!(visual.frames[2].file, "frames/abc123-000003-map.close.jpg");
        // Another session's reader sees none of them.
        assert!(read_visual(&dir, "other").frames.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_budget_ends_with_one_gap_line() {
        let dir = std::env::temp_dir().join(format!("sh-shots-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let shooter = Shooter::new(dir.clone(), "s", Instant::now());
        shooter.inner.lock().unwrap().count = MAX_SHOTS;
        for _ in 0..3 {
            let err = shooter.store(&frame(0), 10, "x", 85, false).unwrap_err();
            assert!(err.contains("no more are taken"), "{err}");
        }
        let visual = read_visual(&dir, "s");
        assert!(visual.frames.is_empty());
        assert_eq!(visual.gaps.len(), 1);
        assert_eq!(visual.gaps[0].2, GapReason::Budget);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn last_picture_does_not_overrun_the_byte_limit() {
        let dir = std::env::temp_dir().join(format!("sh-shots-bytes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shooter = Shooter::new(dir.clone(), "s", Instant::now()).with_room((10, 10));
        assert!(shooter.store(&frame(0), 10, "x", 85, false).is_err());
        assert_eq!(shooter.count(), 0);
        assert!(shooter.inner.lock().unwrap().budget_noted);
        assert!(!dir.join(FRAMES_DIR).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
