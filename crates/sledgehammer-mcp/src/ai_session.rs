//! The tools of an AI-run session: the model looks at the game (`live_screenshot`),
//! plays it (`live_play` and `live_play_status`, only when the server was started with
//! `--free-play`), reads the trace while it is still growing (`live_trace`) and ends
//! the session (`live_end`).
//!
//! They work only in a recording the developer started as an AI session
//! (`Record-<game>.cmd -AiSession`); in any other recording the game refuses them.
//! The game also keeps the limits: input reaches it only while its window is in
//! front, a click only while the pointer is over it, keys that leave the game are
//! refused, and the developer holds all input with Pause. Like every `live_*` tool
//! these are refused outright when an engine-pack hazard forbids discovery probes in
//! the game.
//!
//! A picture shows the game, so it is private like a crash dump: the file stays in
//! the run folder on the developer's PC, and the copy in a tool answer goes to the
//! model the developer chose and nowhere else.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_recorder::protocol::{
    HudRoi, ReactAction, ReactTrigger, MAX_HUD_ROIS, MAX_LIVE_PLAY_MS, MAX_REACT_ACTIONS,
    MAX_REACT_TIMEOUT_MS, MAX_REACT_TRIGGERS,
};
use sledgehammer_trace::script::{self, Script, MAX_SHOT_LABEL};
use sledgehammer_trace::Trace;

use crate::Session;

/// Label of the trace `live_trace` loads: the session in progress.
pub const LIVE_TRACE: &str = "live session";
/// Longest one tool call waits for a play: under the time most clients give a call.
pub(crate) const MAX_WAIT_S: u64 = 50;
/// What the game answers in a recording that is not an AI session.
pub(crate) const NOT_A_SESSION: &str =
    "this recording is not an AI session: the developer starts one with Record-<game>.cmd -AiSession";
/// How long `live_play` waits unless told otherwise.
const DEFAULT_PLAY_WAIT_S: u64 = 20;
/// How often a waiting call asks the game.
const POLL: Duration = Duration::from_millis(100);
/// Largest picture passed on to the client, as base64 text.
const MAX_IMAGE_BASE64: usize = 16 << 20;
/// Most markers listed by `live_trace`.
const MAX_MARKERS: usize = 60;
/// How long `live_end` gives the recorder to write its last window.
const END_GRACE: Duration = Duration::from_millis(400);

pub(crate) fn wait_arg(args: &Value, default_s: u64) -> Result<Duration, String> {
    match args.get("wait_s") {
        None | Some(Value::Null) => Ok(Duration::from_secs(default_s)),
        Some(v) => v
            .as_u64()
            .filter(|s| *s <= MAX_WAIT_S)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("wait_s must be 0 to {MAX_WAIT_S}")),
    }
}

/// What to do next, by how the play stands.
fn with_next(mut status: Value) -> Value {
    let playing = status.get("playing").and_then(Value::as_bool) == Some(true);
    let waiting = status
        .get("waiting_for")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let next = match (playing, waiting) {
        (true, Some(why)) => format!(
            "the play is waiting: {why}. Only the developer can change that; ask them, then call live_play_status with wait_s"
        ),
        (true, None) => "still playing: call live_play_status with wait_s".to_owned(),
        (false, _) if status.get("completed").and_then(Value::as_bool) == Some(false) => {
            "the play was stopped before its end; live_screenshot shows where the game is now"
                .to_owned()
        }
        (false, _) => {
            "live_screenshot shows the result; live_trace, then trace_around with event=script and detail=<marker>, names what ran after each marker".to_owned()
        }
    };
    status["next"] = json!(next);
    status
}

/// The trace so far in a few numbers, and its script markers with how often each
/// was written.
fn summary(trace: &Trace, index: usize) -> Value {
    let mut markers: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
    for e in trace.events.iter().filter(|e| e.kind == "script") {
        let m = markers.entry(e.detail.as_str()).or_default();
        m.0 += 1;
        m.1 = e.t;
    }
    let total = markers.len();
    let listed: Vec<Value> = markers
        .into_iter()
        .take(MAX_MARKERS)
        .map(|(detail, (count, last))| json!({ "detail": detail, "count": count, "last_ms": last }))
        .collect();
    let end_ms = trace
        .windows
        .last()
        .map_or(0, |w| w.t + u64::from(trace.window_ms));
    json!({
        "trace": index,
        "label": LIVE_TRACE,
        "end_ms": end_ms,
        "windows": trace.windows.len(),
        "inputs": trace.inputs.len(),
        "events": trace.events.len(),
        "script_events": listed,
        "script_events_total": total,
    })
}

impl Session {
    /// Lets the model send play scripts of its own (`live_play`). Off unless the
    /// developer starts the server with `--free-play`.
    pub fn allow_free_play(&mut self) {
        self.free_play = true;
    }

    pub(crate) fn live_screenshot(&mut self, args: &Value) -> Result<Value, String> {
        let mut req = json!({ "cmd": "screenshot", "inline": true });
        if let Some(label) = args.get("label").filter(|v| !v.is_null()) {
            let label = label
                .as_str()
                .filter(|l| script::shot_label_ok(l))
                .ok_or_else(|| {
                    format!("label must be 1 to {MAX_SHOT_LABEL} of a-z A-Z 0-9 . _ -")
                })?;
            req["label"] = json!(label);
        }
        for (key, lo, hi) in [("max_side", 320, 3840), ("quality", 1, 100)] {
            if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
                let n = v
                    .as_u64()
                    .filter(|n| (lo..=hi).contains(n))
                    .ok_or_else(|| format!("{key} must be {lo} to {hi}"))?;
                req[key] = json!(n);
            }
        }
        if let Some(crop_val) = args.get("crop").filter(|v| !v.is_null()) {
            let arr = crop_val
                .as_array()
                .filter(|a| a.len() == 4)
                .ok_or_else(|| {
                    "crop must be [x, y, w, h] of four integers in 0..=1000".to_owned()
                })?;
            let mut rect = [0u16; 4];
            for (i, v) in arr.iter().enumerate() {
                let n = v
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&n| n <= 1000)
                    .ok_or_else(|| {
                        "crop must be [x, y, w, h] of four integers in 0..=1000".to_owned()
                    })?;
                rect[i] = n;
            }
            if rect[2] == 0
                || rect[3] == 0
                || u32::from(rect[0]) + u32::from(rect[2]) > 1000
                || u32::from(rect[1]) + u32::from(rect[3]) > 1000
            {
                return Err(
                    "crop [x, y, w, h] must have w >= 1, h >= 1, x + w <= 1000, and y + h <= 1000"
                        .into(),
                );
            }
            req["crop"] = json!(rect);
        }
        if args.get("thumb").and_then(Value::as_bool) == Some(true) {
            req["thumb"] = json!(true);
        }
        let mut shot = self.ask(&req)?;
        let has_picture = shot
            .get("jpeg_base64")
            .and_then(Value::as_str)
            .is_some_and(|d| d.starts_with("/9j/") && d.len() <= MAX_IMAGE_BASE64);
        if !has_picture {
            return Err("the game answered without a picture".into());
        }
        if shot.get("blank").and_then(Value::as_bool) == Some(true) {
            shot["note"] = json!("the picture is one flat colour: a black or loading screen, or the game runs in exclusive full screen, which a picture cannot see (the developer switches it to borderless or windowed)");
        }
        Ok(shot)
    }

    /// Polls cheap `96x60` grayscale thumbnails (`FrameGate`) inside the game until the
    /// screen settles (or `timeout_ms` elapses).
    pub(crate) fn live_wait_settled(&mut self, args: &Value) -> Result<Value, String> {
        let mut req = json!({ "cmd": "wait_settled" });
        for (key, lo, hi) in [
            ("timeout_ms", 200u64, 60_000u64),
            ("poll_ms", 50, 1_000),
            ("stable_ms", 100, 5_000),
        ] {
            if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
                let n = v
                    .as_u64()
                    .filter(|n| (lo..=hi).contains(n))
                    .ok_or_else(|| format!("{key} must be {lo} to {hi}"))?;
                req[key] = json!(n);
            }
        }
        if let Some(v) = args.get("max_diff").filter(|v| !v.is_null()) {
            let n = v
                .as_f64()
                .filter(|n| n.is_finite() && (0.1..=64.0).contains(n))
                .ok_or_else(|| "max_diff must be 0.1 to 64.0".to_owned())?;
            req["max_diff"] = json!(n);
        }
        if let Some(v) = args.get("max_dhash_bits").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| *n <= 64)
                .ok_or_else(|| "max_dhash_bits must be 0 to 64".to_owned())?;
            req["max_dhash_bits"] = json!(n);
        }
        if let Some(v) = args.get("wait_for_change").filter(|v| !v.is_null()) {
            let b = v
                .as_bool()
                .ok_or_else(|| "wait_for_change must be true or false".to_owned())?;
            req["wait_for_change"] = json!(b);
        }
        self.ask(&req)
    }

    /// Requests the game process to bring its main visible window to the foreground.
    pub(crate) fn live_focus_game(&mut self) -> Result<Value, String> {
        if !self.free_play {
            return Err(
                "free play is off: live_focus_game requires starting sledgehammer-mcp with --free-play"
                    .into(),
            );
        }
        self.ask(&json!({ "cmd": "focus_game" }))
    }

    /// Registers or queries named HUD ROIs and zero-token `dhash` scene classification via
    /// the persistent WGC live feed.
    pub(crate) fn live_hud_watch(&mut self, args: &Value) -> Result<Value, String> {
        if !self.free_play {
            return Err(
                "free play is off: live_hud_watch requires starting sledgehammer-mcp with --free-play"
                    .into(),
            );
        }
        let mut req = json!({ "cmd": "hud_watch" });
        if let Some(clear) = args.get("clear").filter(|v| !v.is_null()) {
            let b = clear
                .as_bool()
                .ok_or_else(|| "clear must be true or false".to_owned())?;
            req["clear"] = json!(b);
        }
        if let Some(rois_val) = args.get("rois").filter(|v| !v.is_null()) {
            let rois: Vec<HudRoi> = serde_json::from_value(rois_val.clone())
                .map_err(|e| format!("invalid rois: {e}"))?;
            if rois.len() > MAX_HUD_ROIS {
                return Err(format!("at most {MAX_HUD_ROIS} HUD ROIs may be watched"));
            }
            for roi in &rois {
                roi.validate()?;
            }
            req["rois"] = serde_json::to_value(&rois).map_err(|e| e.to_string())?;
        }
        if let Some(scene) = args.get("learn_scene").filter(|v| !v.is_null()) {
            let s = scene
                .as_str()
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 48
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                })
                .ok_or_else(|| {
                    "learn_scene must be 1..=48 safe ASCII identifier chars".to_owned()
                })?;
            req["learn_scene"] = json!(s);
        }
        self.ask(&req)
    }

    /// Returns a compact multi-frame instant-replay burst (1..=5 keyframes) from the
    /// persistent live-feed ring buffer.
    pub(crate) fn live_feed_burst(&mut self, args: &Value) -> Result<Value, String> {
        if !self.free_play {
            return Err(
                "free play is off: live_feed_burst requires starting sledgehammer-mcp with --free-play"
                    .into(),
            );
        }
        let mut req = json!({ "cmd": "feed_burst", "inline": true });
        if let Some(v) = args.get("max_frames").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (1..=5).contains(n))
                .ok_or_else(|| "max_frames must be 1 to 5".to_owned())?;
            req["max_frames"] = json!(n);
        }
        if let Some(v) = args.get("max_side").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (240..=1280).contains(n))
                .ok_or_else(|| "max_side must be 240 to 1280".to_owned())?;
            req["max_side"] = json!(n);
        }
        if let Some(v) = args.get("inline").filter(|v| !v.is_null()) {
            let b = v
                .as_bool()
                .ok_or_else(|| "inline must be true or false".to_owned())?;
            req["inline"] = json!(b);
        }
        self.ask(&req)
    }

    /// Runs a native 30 Hz reactive loop inside the game, firing atomic `< 5 ms` reflex
    /// actions (scan narrowing, object diff, canary snapshot, pause, key press) on the
    /// exact frame a visual, HUD, watchpoint, or memory trigger matches.
    pub(crate) fn live_react(&mut self, args: &Value) -> Result<Value, String> {
        if !self.free_play {
            return Err(
                "free play is off: live_react requires starting sledgehammer-mcp with --free-play"
                    .into(),
            );
        }
        if let Some(why) = self.directed_blocks_play() {
            return Err(why);
        }
        let triggers_val = args
            .get("triggers")
            .filter(|v| !v.is_null())
            .ok_or("triggers (non-empty array) is required")?;
        let triggers: Vec<ReactTrigger> = serde_json::from_value(triggers_val.clone())
            .map_err(|e| format!("invalid triggers: {e}"))?;
        if triggers.is_empty() || triggers.len() > MAX_REACT_TRIGGERS {
            return Err(format!(
                "live_react requires 1..={MAX_REACT_TRIGGERS} triggers"
            ));
        }
        let actions: Vec<ReactAction> = match args.get("actions").filter(|v| !v.is_null()) {
            Some(v) => {
                serde_json::from_value(v.clone()).map_err(|e| format!("invalid actions: {e}"))?
            }
            None => Vec::new(),
        };
        if actions.len() > MAX_REACT_ACTIONS {
            return Err(format!("at most {MAX_REACT_ACTIONS} actions are allowed"));
        }
        for action in &actions {
            if let ReactAction::PressKey { key } = action {
                script::check_ai_input(&[script::Step {
                    press: Some(key.clone()),
                    ms: Some(80),
                    ..script::Step::default()
                }])?;
            }
        }
        let mut req = json!({
            "cmd": "react",
            "triggers": triggers,
            "actions": actions,
        });
        if let Some(v) = args.get("timeout_ms").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (200..=MAX_REACT_TIMEOUT_MS).contains(n))
                .ok_or_else(|| format!("timeout_ms must be 200 to {MAX_REACT_TIMEOUT_MS}"))?;
            req["timeout_ms"] = json!(n);
        }
        if let Some(v) = args.get("poll_ms").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (20..=250).contains(n))
                .ok_or_else(|| "poll_ms must be 20 to 250".to_owned())?;
            req["poll_ms"] = json!(n);
        }
        if let Some(script_val) = args.get("play_script").filter(|v| !v.is_null()) {
            let play_script: Script = match script_val {
                Value::String(text) => serde_json::from_str(text),
                other => serde_json::from_value(other.clone()),
            }
            .map_err(|e| format!("not a play script: {e}"))?;
            script::check_ai_input(&play_script.steps)?;
            let tl = script::expand(&play_script)?;
            if tl.duration_ms > MAX_LIVE_PLAY_MS {
                return Err(format!(
                    "play_script runs {} s: max {} s",
                    tl.duration_ms / 1000,
                    MAX_LIVE_PLAY_MS / 1000
                ));
            }
            req["play_script"] = serde_json::to_value(&play_script).map_err(|e| e.to_string())?;
        }
        self.directed_lost_track();
        self.ask(&req)
    }

    /// Bounded closed-loop traversal (`<= 15 s`) with optical-flow unstuck recovery and
    /// instant `ReactTrigger` reflexes.
    pub(crate) fn live_steer(&mut self, args: &Value) -> Result<Value, String> {
        if !self.free_play {
            return Err(
                "free play is off: live_steer requires starting sledgehammer-mcp with --free-play"
                    .into(),
            );
        }
        if let Some(why) = self.directed_blocks_play() {
            return Err(why);
        }
        let mut req = json!({ "cmd": "steer" });
        if let Some(v) = args.get("move_key").filter(|v| !v.is_null()) {
            let key = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("move_key must be a non-empty key name")?;
            script::check_ai_input(&[script::Step {
                hold: Some(key.to_owned()),
                ms: Some(1_000),
                ..script::Step::default()
            }])?;
            req["move_key"] = json!(key);
        }
        if let Some(v) = args.get("timeout_ms").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (500..=15_000).contains(n))
                .ok_or_else(|| "timeout_ms must be 500 to 15000".to_owned())?;
            req["timeout_ms"] = json!(n);
        }
        if let Some(v) = args.get("stuck_ms").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (250..=5_000).contains(n))
                .ok_or_else(|| "stuck_ms must be 250 to 5000".to_owned())?;
            req["stuck_ms"] = json!(n);
        }
        if let Some(v) = args.get("turn_dx").filter(|v| !v.is_null()) {
            let n = v
                .as_i64()
                .filter(|n| (-900..=900).contains(n))
                .ok_or_else(|| "turn_dx must be -900 to 900".to_owned())?;
            req["turn_dx"] = json!(n);
        }
        if let Some(v) = args.get("triggers").filter(|v| !v.is_null()) {
            let triggers: Vec<ReactTrigger> =
                serde_json::from_value(v.clone()).map_err(|e| format!("invalid triggers: {e}"))?;
            if triggers.len() > MAX_REACT_TRIGGERS {
                return Err(format!("at most {MAX_REACT_TRIGGERS} triggers are allowed"));
            }
            req["triggers"] = serde_json::to_value(&triggers).map_err(|e| e.to_string())?;
        }
        if let Some(v) = args.get("actions").filter(|v| !v.is_null()) {
            let actions: Vec<ReactAction> =
                serde_json::from_value(v.clone()).map_err(|e| format!("invalid actions: {e}"))?;
            if actions.len() > MAX_REACT_ACTIONS {
                return Err(format!("at most {MAX_REACT_ACTIONS} actions are allowed"));
            }
            for action in &actions {
                if let ReactAction::PressKey { key } = action {
                    script::check_ai_input(&[script::Step {
                        press: Some(key.clone()),
                        ms: Some(80),
                        ..script::Step::default()
                    }])?;
                }
            }
            req["actions"] = serde_json::to_value(&actions).map_err(|e| e.to_string())?;
        }
        self.directed_lost_track();
        self.ask(&req)
    }

    pub(crate) fn live_play(&mut self, args: &Value) -> Result<Value, String> {
        if !self.free_play {
            return Err("free play is off: this server sends no scripts of the model's own. The developer turns it on by starting sledgehammer-mcp with --free-play".into());
        }
        if let Some(why) = self.directed_blocks_play() {
            return Err(why);
        }
        let script: Script = match args.get("script") {
            None | Some(Value::Null) => return Err("script is required".into()),
            Some(Value::String(text)) => serde_json::from_str(text),
            Some(other) => serde_json::from_value(other.clone()),
        }
        .map_err(|e| format!("not a play script: {e}"))?;
        // Checked here the way the game checks it, so a refused script costs no trip.
        script::check_ai_input(&script.steps)?;
        let timeline = script::expand(&script)?;
        if timeline.duration_ms > MAX_LIVE_PLAY_MS {
            return Err(format!(
                "the script runs {} s: one play is at most {} s",
                timeline.duration_ms / 1000,
                MAX_LIVE_PLAY_MS / 1000
            ));
        }
        let wait = wait_arg(args, DEFAULT_PLAY_WAIT_S)?;
        self.ask(&json!({ "cmd": "play", "script": script }))?;
        // A directed session no longer knows which state the game is in.
        self.directed_lost_track();
        self.wait_for_play(wait)
    }

    pub(crate) fn live_play_status(&mut self, args: &Value) -> Result<Value, String> {
        if args.get("stop").and_then(Value::as_bool) == Some(true) {
            return self.ask(&json!({ "cmd": "play_stop" })).map(with_next);
        }
        let wait = wait_arg(args, 0)?;
        self.wait_for_play(wait)
    }

    /// How the play stands, asked again until it has ended or `wait` has passed.
    pub(crate) fn play_status_within(&mut self, wait: Duration) -> Result<Value, String> {
        let deadline = Instant::now() + wait;
        loop {
            let status = self.ask(&json!({ "cmd": "play_status" }))?;
            let left = deadline.saturating_duration_since(Instant::now());
            if status.get("playing").and_then(Value::as_bool) != Some(true) || left.is_zero() {
                return Ok(status);
            }
            std::thread::sleep(POLL.min(left));
        }
    }

    fn wait_for_play(&mut self, wait: Duration) -> Result<Value, String> {
        self.play_status_within(wait).map(with_next)
    }

    /// Active AI session status object and optional trace path (`None` in watch-only mode).
    fn live_session_trace_path(&mut self) -> Result<Option<String>, String> {
        Self::trace_from_status(&self.live_status()?)
    }

    fn trace_from_status(status: &Value) -> Result<Option<String>, String> {
        let session = status
            .get("session")
            .filter(|s| s.is_object())
            .ok_or(NOT_A_SESSION)?;
        if session.get("watch_only").and_then(Value::as_bool) == Some(true)
            || session.get("trace").is_some_and(Value::is_null)
        {
            return Ok(None);
        }
        session
            .get("trace")
            .and_then(Value::as_str)
            .filter(|p| p.to_ascii_lowercase().ends_with(".shtrace"))
            .map(|p| Some(p.to_owned()))
            .ok_or_else(|| "the game did not name its trace file".to_owned())
    }

    /// The trace file of the running AI session, as the game names it.
    pub(crate) fn live_trace_path(&mut self) -> Result<String, String> {
        self.live_session_trace_path()?.ok_or_else(|| {
            "this AI session is running in watch-only mode (no 1 kHz stack trace is being recorded); use live_screenshot, live_play, live_scan, and live_watch instead".to_owned()
        })
    }

    pub(crate) fn load_live_trace(&mut self, path: &str) -> Result<Value, String> {
        // The recorder keeps the file open for writing and shares it for reading; a
        // record cut off at the end is left out until the next read.
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let trace = Trace::read(&bytes).map_err(|e| format!("{path}: {e}"))?;
        let index = self.put_live_trace(trace)?;
        Ok(summary(&self.traces[index].1, index))
    }

    pub(crate) fn live_trace(&mut self) -> Result<Value, String> {
        let path = self.live_trace_path()?;
        let mut out = self.load_live_trace(&path)?;
        out["next"] = json!("the trace_* tools read it as this trace index: trace_around with event=script and detail=<marker> names what ran after each marker. Call live_trace again after more play");
        Ok(out)
    }

    /// Driver cleanup uses the same verified status for trace metadata and
    /// identity. No second status response can change the target.
    pub(crate) fn end_verified(&mut self, status: &Value) -> Result<Value, String> {
        let request = sledgehammer_autopilot::live_session::guarded_end_request(status);
        let reply = self.link_request(&request)?;
        if reply["ok"] != true || reply["ended"] != true {
            return Err("the recorder did not acknowledge the guarded end".into());
        }
        self.directed_ended();
        Ok(json!({"ok":true, "ended":true}))
    }

    pub(crate) fn live_end(&mut self) -> Result<Value, String> {
        let path = if self.live.guarded_only {
            let status = self
                .live
                .verified_end
                .take()
                .ok_or("no verified attachment for end")?;
            let path = Self::trace_from_status(&status)?;
            self.end_verified(&status)?;
            path
        } else {
            let path = self.live_session_trace_path()?;
            let reply = self.ask(&json!({ "cmd": "end" }))?;
            if reply["ended"] != true {
                return Err("the recorder did not acknowledge end".into());
            }
            self.directed_ended();
            path
        };
        if let Some(trace_path) = path {
            // The recorder writes its last window on the game's next frame; then the
            // harness closes the game and moves the file to its run folder.
            std::thread::sleep(END_GRACE);
            let trace = self.load_live_trace(&trace_path).ok();
            Ok(json!({
                "ended": true,
                "trace": trace,
                "next": "the session is over: the developer's harness closes the game and copies the trace and the pictures to its run folder. The trace_* tools still read what was loaded here",
            }))
        } else {
            Ok(json!({
                "ended": true,
                "trace": Value::Null,
                "watch_only": true,
                "next": "the watch-only AI session is over: the developer's harness closes the game and copies the pictures to its run folder",
            }))
        }
    }
}

/// The tool definitions. `free_play` adds the two tools that send the model's own
/// scripts.
pub(crate) fn tools(free_play: bool) -> Vec<Value> {
    let wait = |default: u64| json!({ "type": "integer", "minimum": 0, "maximum": MAX_WAIT_S, "description": format!("Seconds to wait for the play to end (default {default})") });
    let mut list = vec![
        json!({
            "name": "live_screenshot",
            "description": "AI session (the developer started the recording with -AiSession): a picture of the game window as it is now, returned as an image and saved next to the trace on the developer's PC. Use it to see which screen the game is on before and after an action, or pass crop [x, y, w, h] in 0..=1000 permille to zoom into a HUD corner (ammo, health, currency) at native pixel resolution. changed_bits compares its layout with the picture before: a few of 64 bits is the same screen, about half another screen. blank: true is one flat colour. Taken only while the game window is in front; nothing else on the screen is ever captured.",
            "inputSchema": { "type": "object", "properties": {
                "label": { "type": "string", "description": "Part of the file name, 1 to 40 of a-z A-Z 0-9 . _ - (default shot)" },
                "max_side": { "type": "integer", "minimum": 320, "maximum": 3840, "description": "Longest side in pixels (default 1280)" },
                "quality": { "type": "integer", "minimum": 1, "maximum": 100, "description": "JPEG quality (default 85)" },
                "crop": { "type": "array", "items": { "type": "integer", "minimum": 0, "maximum": 1000 }, "minItems": 4, "maxItems": 4, "description": "Optional normalized [x, y, w, h] sub-rectangle (0..=1000 permille of the game window) captured at native resolution before scaling, e.g. [750, 750, 250, 250] for a bottom-right ammo counter" }
            } }
        }),
        json!({
            "name": "live_wait_settled",
            "description": "AI session (FrameGate): polls compact 96x60 grayscale thumbnails of the game window until consecutive frames stay within max_diff for stable_ms (or timeout_ms elapses), without writing screenshots to disk. Use after pressing Continue or opening a menu to wait dynamically for loading screens and transitions to finish.",
            "inputSchema": { "type": "object", "properties": {
                "timeout_ms": { "type": "integer", "minimum": 200, "maximum": 60000, "description": "Maximum wait in ms (default 10000)" },
                "poll_ms": { "type": "integer", "minimum": 50, "maximum": 1000, "description": "Sampling interval in ms (default 150)" },
                "stable_ms": { "type": "integer", "minimum": 100, "maximum": 5000, "description": "Consecutive quiet duration in ms required to call the screen settled (default 450)" },
                "max_diff": { "type": "number", "minimum": 0.1, "maximum": 64.0, "description": "Maximum 0..=255 mean luma difference between consecutive thumbnails considered stable (default 2.5)" },
                "max_dhash_bits": { "type": "integer", "minimum": 0, "maximum": 64, "description": "Maximum 64-bit dhash layout bit distance considered stable even with animated backgrounds (default 3)" },
                "wait_for_change": { "type": "boolean", "description": "When true, first wait until the screen changes by at least max_diff or > max_dhash_bits from the initial frame before checking stability (default false)" }
            } }
        }),
        json!({
            "name": "live_trace",
            "description": "AI session: load what the recorder has written so far (the trace is still growing) so the trace_* tools can read it, replacing the copy loaded before. Answers with its trace index, how far it reaches and the script markers in it with their counts.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "live_end",
            "description": "AI session: end the session. A play in progress is stopped, the recorder writes its last window, and the developer's harness closes the game and copies the trace and the pictures to its run folder. Loads the final trace first. Cannot be undone: nothing can be played or looked at afterwards.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ];
    if free_play {
        list.push(json!({
            "name": "live_play",
            "description": "AI session, free play: replay a short play script into the game now (steps: wait_ms, press, hold, mouse_move, move_at [x,y] in 0..=1000, click, click_at [x,y] in 0..=1000 with optional button, marker, screenshot, repeat; at most 10 minutes). Put a marker before each thing you want to find in the trace. Keys that leave the game are refused (Windows key, Alt+Tab, Alt+F4, overlay keys). Input reaches the game only while its window is in front, a click only while the pointer is over it, and the developer holds everything with Pause in the game. Waits up to wait_s for the script to end; if it is still playing, live_play_status goes on waiting.",
            "inputSchema": { "type": "object", "properties": {
                "script": { "type": "object", "description": "{\"name\":\"open the map\",\"steps\":[{\"marker\":\"map_open\"},{\"press\":\"M\"},{\"wait_ms\":1500},{\"screenshot\":\"map\"}]}" },
                "wait_s": wait(DEFAULT_PLAY_WAIT_S)
            }, "required": ["script"] }
        }));
        list.push(json!({
            "name": "live_play_status",
            "description": "AI session, free play: how the play in progress, or the last one, is going: actions sent, what it is waiting for (the game window is not in front; the developer is holding input) and, once it ended, whether it completed, clicks not sent and pictures taken. stop: true stops it and releases every key.",
            "inputSchema": { "type": "object", "properties": {
                "wait_s": wait(0),
                "stop": { "type": "boolean" }
            } }
        }));
        list.push(json!({
            "name": "live_focus_game",
            "description": "AI session, free play: brings the game's main visible window to the foreground (restoring it if minimized) so screenshots and play scripts can proceed without manually clicking the window first.",
            "inputSchema": { "type": "object", "properties": {} }
        }));
        list.push(json!({
            "name": "live_hud_watch",
            "description": "AI session, free play (persistent WGC live feed): register or poll up to 12 named HUD ROI crops ([x,y,w,h] in 0..=1000 permille) and optionally cache the current layout dhash under learn_scene for zero-token scene classification. Returns fill_ratio, fill_delta, ROI dhash/changed_bits, damage_flash, motion_state, and scene in ~3 ms with zero vision tokens.",
            "inputSchema": { "type": "object", "properties": {
                "rois": { "type": "array", "maxItems": MAX_HUD_ROIS, "items": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Short identifier e.g. health_bar, stamina_bar, ammo_box" },
                        "crop": { "type": "array", "items": { "type": "integer", "minimum": 0, "maximum": 1000 }, "minItems": 4, "maxItems": 4 }
                    },
                    "required": ["name", "crop"]
                } },
                "learn_scene": { "type": "string", "description": "Optional scene state label (e.g. world_hud, pause_menu, inventory) cached against the current frame's dhash" },
                "clear": { "type": "boolean", "description": "Clear registered ROIs, cached scenes, and rolling ring buffer first" }
            } }
        }));
        list.push(json!({
            "name": "live_feed_burst",
            "description": "AI session, free play (instant replay): captures the current frame into the rolling ring buffer and returns 1..=5 recent keyframes (with per-frame HUD/motion telemetry) as image blocks for inspecting fast combat hits or transient menu flashes.",
            "inputSchema": { "type": "object", "properties": {
                "max_frames": { "type": "integer", "minimum": 1, "maximum": 5, "description": "How many recent keyframes to return (default 4)" },
                "max_side": { "type": "integer", "minimum": 240, "maximum": 1280, "description": "Max pixel side for newly captured keyframe (default 640)" },
                "inline": { "type": "boolean", "description": "Return image blocks (default true)" }
            } }
        }));
        list.push(json!({
            "name": "live_react",
            "description": "AI session, free play (30 Hz native reflex loop): runs inside the game process at up to 30 Hz without LLM round-trips. Optionally starts play_script, polls persistent WGC telemetry, HUD ROIs, damage vignette, hardware watchpoints, and live memory against triggers (hud_bar_drop, hud_bar_rise, damage_flash, roi_changed, scene_changed, watch_hit, memory_delta), and executes actions atomically in < 5 ms on the exact trigger frame (stop_play, scan_next, probe_diff, canary_snapshot, pause_game, press_key, capture_burst).",
            "inputSchema": { "type": "object", "properties": {
                "timeout_ms": { "type": "integer", "minimum": 200, "maximum": MAX_REACT_TIMEOUT_MS, "description": "Max wait duration in ms (default 10000)" },
                "poll_ms": { "type": "integer", "minimum": 20, "maximum": 250, "description": "Polling interval in ms (default 33 for ~30 Hz)" },
                "play_script": { "type": "object", "description": "Optional validated play script launched immediately after baseline capture" },
                "triggers": { "type": "array", "minItems": 1, "maxItems": MAX_REACT_TRIGGERS, "description": "Trigger list: each object has kind in [hud_bar_drop, hud_bar_rise, damage_flash, roi_changed, scene_changed, watch_hit, memory_delta]" },
                "actions": { "type": "array", "maxItems": MAX_REACT_ACTIONS, "description": "Atomic reflex actions on match: each object has action in [stop_play, scan_next, probe_diff, canary_snapshot, pause_game, press_key, capture_burst]" }
            }, "required": ["triggers"] }
        }));
        list.push(json!({
            "name": "live_steer",
            "description": "AI session, free play (closed-loop traversal): holds move_key (default W) for up to 15 s while monitoring 30 Hz optical flow; automatically strafes and turns when blocked by a wall for stuck_ms, and immediately stops + executes actions if any ReactTrigger fires (e.g. combat damage_flash, hud_bar_drop, watch_hit, scene_changed).",
            "inputSchema": { "type": "object", "properties": {
                "move_key": { "type": "string", "description": "Validated forward movement key (default W)" },
                "timeout_ms": { "type": "integer", "minimum": 500, "maximum": 15000, "description": "Max steering duration in ms (default 6000)" },
                "stuck_ms": { "type": "integer", "minimum": 250, "maximum": 5000, "description": "Stuck duration before strafe+turn recovery (default 700)" },
                "turn_dx": { "type": "integer", "minimum": -900, "maximum": 900, "description": "Relative horizontal camera turn during unstuck recovery (default 180)" },
                "triggers": { "type": "array", "maxItems": MAX_REACT_TRIGGERS, "description": "Optional ReactTrigger stop/reflex conditions" },
                "actions": { "type": "array", "maxItems": MAX_REACT_ACTIONS, "description": "Optional ReactAction list executed when a trigger fires" }
            } }
        }));
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_step_follows_how_the_play_stands() {
        let next = |v: Value| with_next(v)["next"].as_str().unwrap().to_owned();
        assert!(next(json!({ "playing": true })).starts_with("still playing"));
        let waiting =
            next(json!({ "playing": true, "waiting_for": "the game window is not in front" }));
        assert!(
            waiting.contains("the game window is not in front") && waiting.contains("developer"),
            "{waiting}"
        );
        assert!(next(json!({ "playing": false, "completed": false }))
            .contains("stopped before its end"));
        assert!(next(json!({ "playing": false, "completed": true })).contains("trace_around"));
        assert!(next(json!({ "playing": false })).contains("live_trace"));
    }

    #[test]
    fn a_wait_is_bounded() {
        assert_eq!(wait_arg(&json!({}), 20).unwrap(), Duration::from_secs(20));
        assert_eq!(
            wait_arg(&json!({ "wait_s": 0 }), 20).unwrap(),
            Duration::ZERO
        );
        assert_eq!(
            wait_arg(&json!({ "wait_s": 50 }), 0).unwrap(),
            Duration::from_secs(50)
        );
        for bad in [
            json!({ "wait_s": 51 }),
            json!({ "wait_s": -1 }),
            json!({ "wait_s": "long" }),
        ] {
            assert!(wait_arg(&bad, 0).is_err(), "{bad}");
        }
    }

    #[test]
    fn free_play_adds_the_two_tools_that_send_input() {
        let names = |free| -> Vec<String> {
            tools(free)
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            names(false),
            [
                "live_screenshot",
                "live_wait_settled",
                "live_trace",
                "live_end"
            ]
        );
        assert_eq!(
            names(true),
            [
                "live_screenshot",
                "live_wait_settled",
                "live_trace",
                "live_end",
                "live_play",
                "live_play_status",
                "live_focus_game",
                "live_hud_watch",
                "live_feed_burst",
                "live_react",
                "live_steer"
            ]
        );
    }
}
