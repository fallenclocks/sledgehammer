//! Platform-neutral live-feed ring buffer, HUD ROI telemetry, zero-token `dhash`
//! scene-state classifier, and reactive trigger/action specifications (Wave 4A + 4B).
//!
//! Keeps all frame analysis, ROI tracking, scene caching, and trigger evaluation free of
//! OS calls so the entire reactive decision core is unit-tested on both Windows and Linux.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::frame::{base64, distance, validate_crop_norm, Frame, Thumbnail};
use crate::memscan::{Filter, ValueType};

/// Maximum named HUD ROI crops watched simultaneously per live session.
pub const MAX_HUD_ROIS: usize = 12;
/// Maximum rolling frame telemetry samples kept in [`FeedRingBuffer`].
pub const MAX_RING_FRAMES: usize = 60;
/// Maximum compact JPEG keyframes retained in [`FeedRingBuffer`] for instant replay bursts.
pub const MAX_RING_KEYFRAMES: usize = 16;
/// Maximum learned scene states cached in [`SceneCache`].
pub const MAX_SCENE_STATES: usize = 32;
/// Maximum `dhash` centroids retained per learned scene state.
pub const MAX_CENTROIDS_PER_SCENE: usize = 4;
/// Default maximum `dhash` Hamming distance to match a cached scene state without vision.
pub const DEFAULT_SCENE_MAX_BITS: u32 = 8;
/// Maximum triggers accepted in one `live_react` / `live_steer` request.
pub const MAX_REACT_TRIGGERS: usize = 8;
/// Maximum reflex actions executed on a trigger firing.
pub const MAX_REACT_ACTIONS: usize = 8;
/// Maximum duration of a single `live_react` or `live_steer` call (30 seconds).
pub const MAX_REACT_TIMEOUT_MS: u64 = 30_000;

/// Coarse visual motion classification computed locally from frame-to-frame metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionState {
    /// Nearly dark/flat frame (loading screen or fade-to-black).
    LoadingDark,
    /// Virtually zero pixel or layout change (menus, pause screen).
    StaticMenu,
    /// Static layout (`dhash` quiet) with mild background shader/particle motion.
    WorldStill,
    /// Significant pixel and layout motion (camera turning, running, combat).
    WorldMoving,
}

/// One registered HUD region of interest in normalized `[x, y, w, h]` permille (`0..=1000`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HudRoi {
    /// Stable short identifier (e.g., `"health_bar"`, `"stamina_bar"`, `"ammo_box"`).
    pub name: String,
    /// Normalized `[x, y, w, h]` rectangle (`0..=1000` permille of client area).
    pub crop: [u16; 4],
}

impl HudRoi {
    /// Validates `name` and `crop` bounds.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or `crop` is empty/out of range.
    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty()
            || name.len() > 48
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(
                "ROI name must be 1..=48 ASCII letters, digits, '.', '_' or '-' characters".into(),
            );
        }
        validate_crop_norm(self.crop)?;
        Ok(())
    }
}

/// Per-frame measurements extracted locally from one [`HudRoi`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoiMetrics {
    /// ROI name.
    pub name: String,
    /// Normalized crop rectangle.
    pub crop: [u16; 4],
    /// Estimated horizontal fill ratio (`0.0..=1.0`, ideal for HP/stamina/mana bars).
    pub fill_ratio: f64,
    /// Change in `fill_ratio` relative to the immediately preceding sample.
    pub fill_delta: f64,
    /// 64-bit `dhash` layout fingerprint of this cropped region (hex string).
    pub dhash: String,
    /// Hamming distance against the immediately preceding sample's ROI `dhash`.
    pub changed_bits: u32,
    /// Mean grayscale luma (`0.0..=255.0`) inside this ROI.
    pub mean_luma: f64,
    /// Absolute change in `mean_luma` relative to the previous sample.
    pub luma_delta: f64,
}

/// Structured per-frame telemetry emitted without invoking any vision LLM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameTelemetry {
    /// Session timestamp in milliseconds.
    pub t_ms: u64,
    /// 64-bit global layout `dhash` as 16-char lowercase hex.
    pub dhash: String,
    /// Global `dhash` Hamming distance vs the previous sample.
    pub step_dhash_bits: u32,
    /// Mean absolute `96x60` luma diff (`0.0..=255.0`) vs the previous sample.
    pub step_diff: f64,
    /// Mean grayscale luma (`0.0..=255.0`).
    pub mean_luma: f64,
    /// Outer-border red damage-vignette score (`0.0..=1.0`).
    pub damage_flash: f64,
    /// Change in `damage_flash` vs the previous sample.
    pub damage_flash_delta: f64,
    /// Coarse motion / loading classification.
    pub motion_state: MotionState,
    /// Zero-token learned scene match, when within [`DEFAULT_SCENE_MAX_BITS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<String>,
    /// Hamming distance to the matched cached scene state, when `scene` is `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene_bits: Option<u32>,
    /// Per-ROI measurements for every registered [`HudRoi`].
    pub rois: Vec<RoiMetrics>,
}

/// Compact keyframe returned by `live_feed_burst`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BurstFrame {
    /// Frame telemetry at capture time.
    pub telemetry: FrameTelemetry,
    /// Downscaled JPEG width.
    pub width: u32,
    /// Downscaled JPEG height.
    pub height: u32,
    /// JPEG byte length.
    pub bytes: usize,
    /// Optional base64-encoded JPEG when `inline == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jpeg_base64: Option<String>,
}

/// Zero-token `dhash` scene-state classifier learned incrementally during a session.
#[derive(Debug, Default, Clone)]
pub struct SceneCache {
    states: BTreeMap<String, Vec<u64>>,
}

impl SceneCache {
    /// Associates `dhash` with `state_id` (capped at [`MAX_SCENE_STATES`] states and
    /// [`MAX_CENTROIDS_PER_SCENE`] centroids per state).
    pub fn learn(&mut self, state_id: &str, dhash: u64) -> Result<(), String> {
        let id = state_id.trim();
        if id.is_empty()
            || id.len() > 48
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err("scene state_id must be 1..=48 safe ASCII identifier chars".into());
        }
        if !self.states.contains_key(id) && self.states.len() >= MAX_SCENE_STATES {
            return Err(format!(
                "scene cache is full (max {MAX_SCENE_STATES} states)"
            ));
        }
        let hashes = self.states.entry(id.to_owned()).or_default();
        if !hashes.iter().any(|&h| distance(h, dhash) <= 2) {
            if hashes.len() >= MAX_CENTROIDS_PER_SCENE {
                hashes.remove(0);
            }
            hashes.push(dhash);
        }
        Ok(())
    }

    /// Classifies `dhash` against learned scenes, returning `(state_id, min_hamming_bits)`
    /// when the closest match is within `max_bits`.
    #[must_use]
    pub fn classify(&self, dhash: u64, max_bits: u32) -> Option<(String, u32)> {
        let mut best: Option<(&str, u32)> = None;
        for (state_id, hashes) in &self.states {
            for &h in hashes {
                let d = distance(h, dhash);
                if d <= max_bits && best.is_none_or(|(_, bd)| d < bd) {
                    best = Some((state_id.as_str(), d));
                }
            }
        }
        best.map(|(s, d)| (s.to_owned(), d))
    }

    /// Number of learned scene states.
    #[must_use]
    pub fn len(&self) -> usize {
        self.states.len()
    }

    /// `true` when no scene states are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    /// Learned scene state IDs in deterministic order.
    #[must_use]
    pub fn state_ids(&self) -> Vec<String> {
        self.states.keys().cloned().collect()
    }
}

struct StoredSample {
    telemetry: FrameTelemetry,
    raw_dhash: u64,
    thumb: Thumbnail,
    roi_hashes: BTreeMap<String, (u64, f64, f64)>,
}

struct StoredKeyframe {
    telemetry: FrameTelemetry,
    width: u32,
    height: u32,
    jpeg: Vec<u8>,
}

/// Rolling in-memory live-feed buffer storing lightweight telemetry, thumbnails, HUD ROIs,
/// learned scene states, and bounded compact JPEG keyframes.
#[derive(Default)]
pub struct FeedRingBuffer {
    rois: Vec<HudRoi>,
    scenes: SceneCache,
    samples: VecDeque<StoredSample>,
    keyframes: VecDeque<StoredKeyframe>,
}

impl FeedRingBuffer {
    /// Replaces or clears registered HUD ROIs (up to [`MAX_HUD_ROIS`]).
    ///
    /// # Errors
    /// Returns an error if any ROI is invalid or more than [`MAX_HUD_ROIS`] are passed.
    pub fn set_rois(&mut self, rois: Vec<HudRoi>) -> Result<(), String> {
        if rois.len() > MAX_HUD_ROIS {
            return Err(format!("at most {MAX_HUD_ROIS} HUD ROIs may be watched"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for roi in &rois {
            roi.validate()?;
            if !seen.insert(roi.name.clone()) {
                return Err(format!("duplicate HUD ROI name '{}'", roi.name));
            }
        }
        self.rois = rois;
        Ok(())
    }

    /// Currently registered HUD ROIs.
    #[must_use]
    pub fn rois(&self) -> &[HudRoi] {
        &self.rois
    }

    /// Mutable access to the learned [`SceneCache`].
    pub fn scenes_mut(&mut self) -> &mut SceneCache {
        &mut self.scenes
    }

    /// Read-only access to the learned [`SceneCache`].
    #[must_use]
    pub fn scenes(&self) -> &SceneCache {
        &self.scenes
    }

    /// Clears all registered ROIs, cached scenes, and rolling samples.
    pub fn clear(&mut self) {
        self.rois.clear();
        self.scenes = SceneCache::default();
        self.samples.clear();
        self.keyframes.clear();
    }

    /// Ingests one captured [`Frame`] into the ring buffer, computing all global & ROI
    /// telemetry locally. When `save_keyframe_side` is `Some(max_side)`, also encodes and
    /// retains a compact JPEG keyframe for `live_feed_burst`.
    pub fn push_frame(
        &mut self,
        t_ms: u64,
        frame: &Frame,
        save_keyframe_side: Option<u32>,
    ) -> FrameTelemetry {
        let thumb = frame.thumbnail();
        let raw_dhash = frame.fingerprint();
        let mean_luma = frame.mean_luma();
        let damage_flash = frame.damage_flash_score();

        let (step_diff, step_dhash_bits, prev_flash, prev_rois) = match self.samples.back() {
            Some(prev) => (
                (prev.thumb.diff_score(&thumb) * 100.0).round() / 100.0,
                distance(prev.raw_dhash, raw_dhash),
                prev.telemetry.damage_flash,
                Some(&prev.roi_hashes),
            ),
            None => (0.0, 0, damage_flash, None),
        };
        let damage_flash_delta = ((damage_flash - prev_flash) * 1000.0).round() / 1000.0;

        let motion_state = if frame.is_blank() || mean_luma < 8.0 {
            MotionState::LoadingDark
        } else if step_diff < 0.8 && step_dhash_bits <= 1 {
            MotionState::StaticMenu
        } else if step_dhash_bits <= 3 && step_diff < 6.0 {
            MotionState::WorldStill
        } else {
            MotionState::WorldMoving
        };

        let mut roi_metrics = Vec::with_capacity(self.rois.len());
        let mut roi_hashes = BTreeMap::new();
        for roi in &self.rois {
            let Some(cropped) = frame.crop_norm(roi.crop) else {
                continue;
            };
            let fill = cropped.bar_fill_ratio();
            let rhash = cropped.fingerprint();
            let rluma = cropped.mean_luma();
            let (changed_bits, fill_delta, luma_delta) =
                match prev_rois.and_then(|m| m.get(&roi.name)) {
                    Some(&(ph, pf, pl)) => (
                        distance(ph, rhash),
                        ((fill - pf) * 1000.0).round() / 1000.0,
                        ((rluma - pl).abs() * 100.0).round() / 100.0,
                    ),
                    None => (0, 0.0, 0.0),
                };
            roi_hashes.insert(roi.name.clone(), (rhash, fill, rluma));
            roi_metrics.push(RoiMetrics {
                name: roi.name.clone(),
                crop: roi.crop,
                fill_ratio: fill,
                fill_delta,
                dhash: format!("{rhash:016x}"),
                changed_bits,
                mean_luma: rluma,
                luma_delta,
            });
        }

        let (scene, scene_bits) = match self.scenes.classify(raw_dhash, DEFAULT_SCENE_MAX_BITS) {
            Some((s, b)) => (Some(s), Some(b)),
            None => (None, None),
        };

        let telemetry = FrameTelemetry {
            t_ms,
            dhash: format!("{raw_dhash:016x}"),
            step_dhash_bits,
            step_diff,
            mean_luma,
            damage_flash,
            damage_flash_delta,
            motion_state,
            scene,
            scene_bits,
            rois: roi_metrics,
        };

        if let Some(max_side) = save_keyframe_side {
            let small = frame.resize_fit(max_side.clamp(240, 1280));
            let jpeg = small.to_jpeg(72);
            if self.keyframes.len() >= MAX_RING_KEYFRAMES {
                self.keyframes.pop_front();
            }
            self.keyframes.push_back(StoredKeyframe {
                telemetry: telemetry.clone(),
                width: small.width(),
                height: small.height(),
                jpeg,
            });
        }

        if self.samples.len() >= MAX_RING_FRAMES {
            self.samples.pop_front();
        }
        self.samples.push_back(StoredSample {
            telemetry: telemetry.clone(),
            raw_dhash,
            thumb,
            roi_hashes,
        });
        telemetry
    }

    /// Appends a compact JPEG keyframe for `telemetry` + `frame` into the rolling keyframe
    /// ring buffer (used when a reactive trigger fires to guarantee the exact hit frame is kept).
    pub fn push_keyframe(&mut self, telemetry: FrameTelemetry, frame: &Frame, max_side: u32) {
        let small = frame.resize_fit(max_side.clamp(240, 1280));
        let jpeg = small.to_jpeg(72);
        if self.keyframes.len() >= MAX_RING_KEYFRAMES {
            self.keyframes.pop_front();
        }
        self.keyframes.push_back(StoredKeyframe {
            telemetry,
            width: small.width(),
            height: small.height(),
            jpeg,
        });
    }

    /// Most recent frame telemetry, if any frame has been ingested.
    #[must_use]
    pub fn latest(&self) -> Option<&FrameTelemetry> {
        self.samples.back().map(|s| &s.telemetry)
    }

    /// Most recent raw 64-bit `dhash`, if any frame has been ingested.
    #[must_use]
    pub fn latest_raw_dhash(&self) -> Option<u64> {
        self.samples.back().map(|s| s.raw_dhash)
    }

    /// Number of rolling telemetry samples currently buffered.
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Returns up to `max_frames` most recent keyframes from the rolling ring buffer.
    #[must_use]
    pub fn recent_burst(&self, max_frames: usize, inline: bool) -> Vec<BurstFrame> {
        let take = max_frames.clamp(1, 5);
        let skip = self.keyframes.len().saturating_sub(take);
        self.keyframes
            .iter()
            .skip(skip)
            .map(|k| BurstFrame {
                telemetry: k.telemetry.clone(),
                width: k.width,
                height: k.height,
                bytes: k.jpeg.len(),
                jpeg_base64: inline.then(|| base64(&k.jpeg)),
            })
            .collect()
    }
}

/// Declarative visual, memory, or watchpoint condition evaluated natively at 30 Hz
/// inside `sledgehammer_core.dll` during `live_react` / `live_steer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ReactTrigger {
    /// Fires when a registered HUD ROI's `fill_ratio` drops by at least `min_drop`
    /// compared to its baseline at trigger arming (e.g., health or stamina bar hit).
    HudBarDrop {
        /// Registered ROI name (from `live_hud_watch`).
        roi: String,
        /// Minimum drop (`0.01..=1.0`, default `0.04`).
        #[serde(default)]
        min_drop: Option<f64>,
    },
    /// Fires when a registered HUD ROI's `fill_ratio` rises by at least `min_rise`.
    HudBarRise {
        /// Registered ROI name.
        roi: String,
        /// Minimum rise (`0.01..=1.0`, default `0.04`).
        #[serde(default)]
        min_rise: Option<f64>,
    },
    /// Fires when outer-border red damage-vignette score exceeds `min_score` and rises
    /// by at least `min_delta` over baseline.
    DamageFlash {
        /// Absolute floor (`0.02..=1.0`, default `0.12`).
        #[serde(default)]
        min_score: Option<f64>,
        /// Minimum jump over baseline (`0.01..=1.0`, default `0.05`).
        #[serde(default)]
        min_delta: Option<f64>,
    },
    /// Fires when a registered HUD ROI changes layout (`dhash` bits) or brightness.
    RoiChanged {
        /// Registered ROI name.
        roi: String,
        /// Minimum Hamming bit difference vs baseline (default `4`).
        #[serde(default)]
        min_dhash_bits: Option<u32>,
        /// Optional minimum mean luma delta vs baseline (default `8.0`).
        #[serde(default)]
        min_luma_delta: Option<f64>,
    },
    /// Fires when global layout `dhash` jumps by at least `min_dhash_bits` vs baseline
    /// (cutscene, dialogue wheel, death screen, or loading screen).
    SceneChanged {
        /// Minimum Hamming bit distance vs baseline (default `12`).
        #[serde(default)]
        min_dhash_bits: Option<u32>,
    },
    /// Fires as soon as armed hardware watchpoints (`DR0..DR3`) record `>= min_new_hits`
    /// additional hits since `live_react` started.
    WatchHit {
        /// Minimum new hits (default `1`).
        #[serde(default)]
        min_new_hits: Option<u64>,
    },
    /// Polls a live address at 30 Hz and fires as soon as its value matches `filter`
    /// relative to the baseline value read when `live_react` started.
    MemoryDelta {
        /// Live memory address to poll.
        addr: u64,
        /// Value storage type.
        ty: ValueType,
        /// Filter condition (`decreased`, `increased`, `changed`, `exact`, `range`, etc.).
        filter: Filter,
    },
}

/// Atomic native reflex action executed in `< 5 ms` when a [`ReactTrigger`] fires.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum ReactAction {
    /// Immediately stops any currently running `live_play` script.
    StopPlay,
    /// Immediately narrows a named `live_scan` slot on the exact trigger frame.
    ScanNext {
        /// Scan slot name (default `"default"`).
        #[serde(default)]
        slot: Option<String>,
        /// Narrowing filter (e.g., `decreased` on damage frame).
        filter: Filter,
    },
    /// Immediately captures a `live_probe_diff` snapshot on the exact trigger frame.
    ProbeDiff {
        /// Live object base address.
        base: u64,
        /// Optional byte span (`64..=1024`, default `512`).
        #[serde(default)]
        size: Option<u32>,
        /// Baseline label (default `"default"`).
        #[serde(default)]
        label: Option<String>,
        /// Follow 1-hop child pointers (default `true`).
        #[serde(default)]
        follow_pointers: Option<bool>,
        /// Max 1-hop child pointers (`0..=16`, default `8`).
        #[serde(default)]
        max_children: Option<u32>,
    },
    /// Reads passive canary counts at the exact trigger instant.
    CanarySnapshot {
        /// Reset counters to zero as they are read.
        #[serde(default)]
        reset: bool,
    },
    /// Sends `Escape` to freeze a single-player game cleanly right after capturing state.
    PauseGame,
    /// Sends one safe validated key press (e.g., `"X"` to heal or `"Space"` to dodge).
    PressKey {
        /// Safe single-player key name (validated against `check_ai_input`).
        key: String,
    },
    /// Retains the trigger frame in the ring buffer for immediate inspection.
    CaptureBurst,
}

/// Baseline snapshot captured when `live_react` arms its triggers.
#[derive(Debug, Clone, Default)]
pub struct ReactBaseline {
    /// Global `dhash` at arming time.
    pub global_dhash: u64,
    /// Border damage-flash score at arming time.
    pub damage_flash: f64,
    /// Per-ROI `(dhash_u64, fill_ratio, mean_luma)` at arming time.
    pub rois: BTreeMap<String, (u64, f64, f64)>,
    /// Total watchpoint hits summed across slots at arming time.
    pub watch_hits_total: u64,
    /// Baseline live values read for any [`ReactTrigger::MemoryDelta`] addresses.
    pub memory_values: BTreeMap<u64, f64>,
}

impl ReactBaseline {
    /// Captures visual baseline fields from an initial [`FrameTelemetry`] + raw `dhash`.
    #[must_use]
    pub fn from_telemetry(
        t: &FrameTelemetry,
        global_dhash: u64,
        watch_hits_total: u64,
        memory_values: BTreeMap<u64, f64>,
    ) -> Self {
        let mut rois = BTreeMap::new();
        for r in &t.rois {
            let h = u64::from_str_radix(&r.dhash, 16).unwrap_or(0);
            rois.insert(r.name.clone(), (h, r.fill_ratio, r.mean_luma));
        }
        Self {
            global_dhash,
            damage_flash: t.damage_flash,
            rois,
            watch_hits_total,
            memory_values,
        }
    }
}

/// Match result returned when a [`ReactTrigger`] fires.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerMatch {
    /// Zero-based index into the caller's `triggers` array.
    pub index: usize,
    /// Trigger kind label.
    pub kind: String,
    /// Plain-English summary of the measured delta that fired the trigger.
    pub detail: String,
}

/// Evaluates `triggers` against the latest frame telemetry, watchpoint hit count, and
/// polled memory values, returning the first firing [`TriggerMatch`] (if any).
#[must_use]
pub fn evaluate_triggers(
    triggers: &[ReactTrigger],
    baseline: &ReactBaseline,
    current: &FrameTelemetry,
    current_global_dhash: u64,
    current_watch_hits: u64,
    current_memory: &BTreeMap<u64, f64>,
) -> Option<TriggerMatch> {
    for (index, trig) in triggers.iter().enumerate() {
        match trig {
            ReactTrigger::HudBarDrop { roi, min_drop } => {
                let thresh = min_drop.unwrap_or(0.04).clamp(0.01, 1.0);
                if let (Some(&(_, base_fill, _)), Some(cur)) = (
                    baseline.rois.get(roi),
                    current.rois.iter().find(|r| &r.name == roi),
                ) {
                    let drop = base_fill - cur.fill_ratio;
                    if drop >= thresh {
                        return Some(TriggerMatch {
                            index,
                            kind: "hud_bar_drop".into(),
                            detail: format!(
                                "ROI '{roi}' fill_ratio dropped {base_fill:.3} -> {:.3} (-{drop:.3})",
                                cur.fill_ratio
                            ),
                        });
                    }
                }
            }
            ReactTrigger::HudBarRise { roi, min_rise } => {
                let thresh = min_rise.unwrap_or(0.04).clamp(0.01, 1.0);
                if let (Some(&(_, base_fill, _)), Some(cur)) = (
                    baseline.rois.get(roi),
                    current.rois.iter().find(|r| &r.name == roi),
                ) {
                    let rise = cur.fill_ratio - base_fill;
                    if rise >= thresh {
                        return Some(TriggerMatch {
                            index,
                            kind: "hud_bar_rise".into(),
                            detail: format!(
                                "ROI '{roi}' fill_ratio rose {base_fill:.3} -> {:.3} (+{rise:.3})",
                                cur.fill_ratio
                            ),
                        });
                    }
                }
            }
            ReactTrigger::DamageFlash {
                min_score,
                min_delta,
            } => {
                let score_t = min_score.unwrap_or(0.12).clamp(0.02, 1.0);
                let delta_t = min_delta.unwrap_or(0.05).clamp(0.01, 1.0);
                let delta = current.damage_flash - baseline.damage_flash;
                if current.damage_flash >= score_t && delta >= delta_t {
                    return Some(TriggerMatch {
                        index,
                        kind: "damage_flash".into(),
                        detail: format!(
                            "border damage_flash jumped {:.3} -> {:.3} (+{delta:.3})",
                            baseline.damage_flash, current.damage_flash
                        ),
                    });
                }
            }
            ReactTrigger::RoiChanged {
                roi,
                min_dhash_bits,
                min_luma_delta,
            } => {
                let bits_t = min_dhash_bits.unwrap_or(4).min(64);
                let luma_t = min_luma_delta.unwrap_or(8.0).clamp(0.5, 255.0);
                if let (Some(&(base_h, _, base_l)), Some(cur)) = (
                    baseline.rois.get(roi),
                    current.rois.iter().find(|r| &r.name == roi),
                ) {
                    let cur_h = u64::from_str_radix(&cur.dhash, 16).unwrap_or(0);
                    let bits = distance(base_h, cur_h);
                    let ldiff = (cur.mean_luma - base_l).abs();
                    if bits >= bits_t || ldiff >= luma_t {
                        return Some(TriggerMatch {
                            index,
                            kind: "roi_changed".into(),
                            detail: format!(
                                "ROI '{roi}' changed ({bits} dhash bits, {ldiff:.1} luma delta)"
                            ),
                        });
                    }
                }
            }
            ReactTrigger::SceneChanged { min_dhash_bits } => {
                let bits_t = min_dhash_bits.unwrap_or(12).clamp(1, 64);
                let bits = distance(baseline.global_dhash, current_global_dhash);
                if bits >= bits_t {
                    return Some(TriggerMatch {
                        index,
                        kind: "scene_changed".into(),
                        detail: format!("global layout dhash shifted by {bits} bits"),
                    });
                }
            }
            ReactTrigger::WatchHit { min_new_hits } => {
                let want = min_new_hits.unwrap_or(1).max(1);
                let delta = current_watch_hits.saturating_sub(baseline.watch_hits_total);
                if delta >= want {
                    return Some(TriggerMatch {
                        index,
                        kind: "watch_hit".into(),
                        detail: format!("hardware watchpoint recorded {delta} new hit(s)"),
                    });
                }
            }
            ReactTrigger::MemoryDelta { addr, ty, filter } => {
                if let (Some(&before), Some(&now)) =
                    (baseline.memory_values.get(addr), current_memory.get(addr))
                {
                    let tol = if matches!(ty, ValueType::F32 | ValueType::F64) {
                        0.01
                    } else {
                        0.0
                    };
                    if filter_matches(*filter, now, before, tol) {
                        return Some(TriggerMatch {
                            index,
                            kind: "memory_delta".into(),
                            detail: format!("address {addr:#x} changed {before} -> {now}"),
                        });
                    }
                }
            }
        }
    }
    None
}

fn filter_matches(filter: Filter, now: f64, before: f64, tol: f64) -> bool {
    if now.is_nan() {
        return false;
    }
    let near = |a: f64, b: f64| (a - b).abs() <= tol;
    match filter {
        Filter::Exact(x) => near(now, x),
        Filter::Range(lo, hi) => now >= lo && now <= hi,
        Filter::Any => true,
        Filter::Changed => !near(now, before),
        Filter::Unchanged => near(now, before),
        Filter::Increased => now > before + tol,
        Filter::Decreased => now < before - tol,
        Filter::IncreasedBy(d) => near(now - before, d),
        Filter::DecreasedBy(d) => near(before - now, d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_hud_frame(hp_cols: u32, red_border: bool) -> Frame {
        let (w, h) = (200u32, 100u32);
        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                let in_hp = (20..120).contains(&x) && (10..20).contains(&y);
                let border = x < 20 || x >= w - 20 || y < 10 || y >= h - 10;
                if in_hp {
                    if x - 20 < hp_cols {
                        rgb.extend_from_slice(&[220, 40, 40]);
                    } else {
                        rgb.extend_from_slice(&[18, 18, 22]);
                    }
                } else if red_border && border {
                    rgb.extend_from_slice(&[220, 20, 20]);
                } else {
                    // Varied non-blank background so fingerprint & motion are realistic.
                    let v = ((x + y) % 80 + 30) as u8;
                    rgb.extend_from_slice(&[v, v.saturating_add(5), v.saturating_add(10)]);
                }
            }
        }
        Frame::new(w, h, rgb).unwrap()
    }

    #[test]
    fn ring_buffer_tracks_hud_rois_scene_cache_and_burst_keyframes() {
        let mut ring = FeedRingBuffer::default();
        ring.set_rois(vec![HudRoi {
            name: "hp".into(),
            crop: [100, 100, 500, 100],
        }])
        .unwrap();

        let full_hp = make_hud_frame(100, false);
        let t0 = ring.push_frame(1000, &full_hp, Some(320));
        assert_eq!(t0.rois.len(), 1);
        assert_eq!(t0.rois[0].fill_ratio, 1.0);
        assert!(t0.scene.is_none());

        // Learn current screen as world_hud; subsequent matching frame classifies at 0 tokens.
        let h0 = ring.latest_raw_dhash().unwrap();
        ring.scenes_mut().learn("world_hud", h0).unwrap();
        let half_hp = make_hud_frame(50, false);
        let t1 = ring.push_frame(1033, &half_hp, Some(320));
        assert_eq!(t1.scene.as_deref(), Some("world_hud"));
        assert!((t1.rois[0].fill_ratio - 0.50).abs() <= 0.05);
        assert!(t1.rois[0].fill_delta < -0.4);

        let burst = ring.recent_burst(5, true);
        assert_eq!(burst.len(), 2);
        assert!(burst[0].jpeg_base64.is_some());
        assert_eq!(burst[1].telemetry.t_ms, 1033);
    }

    #[test]
    fn reactive_triggers_fire_on_hud_bar_drop_damage_flash_watch_and_memory() {
        let mut ring = FeedRingBuffer::default();
        ring.set_rois(vec![HudRoi {
            name: "hp".into(),
            crop: [100, 100, 500, 100],
        }])
        .unwrap();

        let base_frame = make_hud_frame(100, false);
        let base_t = ring.push_frame(100, &base_frame, None);
        let base_h = ring.latest_raw_dhash().unwrap();
        let mut base_mem = BTreeMap::new();
        base_mem.insert(0x2000_1000, 100.0);
        let baseline = ReactBaseline::from_telemetry(&base_t, base_h, 0, base_mem.clone());

        // No change yet -> nothing triggers.
        let triggers = vec![
            ReactTrigger::HudBarDrop {
                roi: "hp".into(),
                min_drop: Some(0.1),
            },
            ReactTrigger::DamageFlash {
                min_score: Some(0.2),
                min_delta: Some(0.1),
            },
            ReactTrigger::WatchHit {
                min_new_hits: Some(1),
            },
            ReactTrigger::MemoryDelta {
                addr: 0x2000_1000,
                ty: ValueType::F32,
                filter: Filter::Decreased,
            },
        ];
        assert!(evaluate_triggers(&triggers, &baseline, &base_t, base_h, 0, &base_mem).is_none());

        // 1. HP bar drops 100% -> 60% -> HudBarDrop fires.
        let drop_frame = make_hud_frame(60, false);
        let drop_t = ring.push_frame(133, &drop_frame, None);
        let drop_h = ring.latest_raw_dhash().unwrap();
        let m = evaluate_triggers(&triggers, &baseline, &drop_t, drop_h, 0, &base_mem).unwrap();
        assert_eq!(m.kind, "hud_bar_drop");

        // 2. Red vignette flash -> DamageFlash fires.
        let flash_frame = make_hud_frame(100, true);
        let flash_t = ring.push_frame(166, &flash_frame, None);
        let flash_h = ring.latest_raw_dhash().unwrap();
        let m = evaluate_triggers(&triggers, &baseline, &flash_t, flash_h, 0, &base_mem).unwrap();
        assert_eq!(m.kind, "damage_flash");

        // 3. Watchpoint hit -> WatchHit fires.
        let m = evaluate_triggers(&triggers, &baseline, &base_t, base_h, 1, &base_mem).unwrap();
        assert_eq!(m.kind, "watch_hit");

        // 4. Live memory decreases 100.0 -> 82.5 -> MemoryDelta fires.
        let mut cur_mem = BTreeMap::new();
        cur_mem.insert(0x2000_1000, 82.5);
        let m = evaluate_triggers(&triggers, &baseline, &base_t, base_h, 0, &cur_mem).unwrap();
        assert_eq!(m.kind, "memory_delta");
    }
}
