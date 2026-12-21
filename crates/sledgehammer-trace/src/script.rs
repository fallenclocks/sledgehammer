//! Play scripts: what an AI model (or a person) wants the game to do, as timed input.
//!
//! The model writes a short JSON script; the recorder's player replays it into the game
//! while recording, writing a `script` event at every `marker` step so the trace queries
//! can compare "after marker jump" with the rest. Nothing is decided in real time, so
//! the model needs no live view of the game: it reads the trace afterwards.
//!
//! ```json
//! { "name": "jump and walk",
//!   "steps": [
//!     { "wait_ms": 3000 },
//!     { "marker": "walk" }, { "hold": "W", "ms": 3000 },
//!     { "wait_ms": 2000 },
//!     { "repeat": 5, "steps": [
//!         { "marker": "jump" }, { "press": "SPACE" }, { "wait_ms": 1500 } ] },
//!     { "hold": "SHIFT+W", "ms": 2000 },
//!     { "mouse_move": [200, 0] }, { "click": "left" }
//!   ] }
//! ```
//!
//! Each step does exactly one thing: `wait_ms`, `press` (a key or `A+B` combo, held
//! `ms` milliseconds, default 80), `hold` (the same with `ms` required), `mouse_move`
//! (relative `[dx, dy]`), `move_at` (normalized `[x, y]` in `0..=1000` inside the game
//! window's client area), `click` (`left` or `right`), `click_at` (move to normalized
//! `[x, y]` in `0..=1000` inside the game window and click, with optional `button`:
//! `left` or `right`, default `left`), `marker` (a label), `screenshot`
//! (a label; the recorder saves a picture of the game window next to the trace, when
//! the developer started the recording with screenshots allowed), or `repeat` (`steps`
//! that many times). Key names are those of the trace tools (`W`, `SPACE`, `SHIFT`,
//! `MOUSE_LEFT`, `F5`, ...).

use crate::query::key_code;
use serde::{Deserialize, Serialize};

/// Longest a script may run.
pub const MAX_SCRIPT_MS: u64 = 8 * 60 * 60 * 1000;
/// Most actions a script may expand to.
pub const MAX_ACTIONS: usize = 100_000;
/// Deepest `repeat` nesting.
pub const MAX_DEPTH: usize = 4;
/// Default press length.
pub const DEFAULT_PRESS_MS: u64 = 80;
/// Maximum normalized window coordinate (`0..=1000` permille of the game client area).
pub const NORM_MAX: u16 = 1000;
/// Short pause between moving the cursor and pressing the button for `click_at`, so game
/// UI hover states register before the click lands.
pub const CLICK_AT_SETTLE_MS: u64 = 25;
/// Longest screenshot label: it becomes part of a file name.
pub const MAX_SHOT_LABEL: usize = 40;
/// The `script` event the player writes when a script ran to its end.
pub const EVENT_END: &str = "end";
/// The `script` event the player writes when a script was stopped early.
pub const EVENT_STOPPED: &str = "stopped";
/// The `script` event the player writes when input continues after a pause (the game
/// was not in front, or the developer held the input).
pub const EVENT_RESUMED: &str = "resumed";
/// The player's own one-word `script` events. A marker with one of these names could
/// not be told from them in the trace.
pub const PLAYER_EVENTS: [&str; 3] = [EVENT_END, EVENT_STOPPED, EVENT_RESUMED];

/// `true` for a label a screenshot may carry: 1 to [`MAX_SHOT_LABEL`] of
/// `a-z A-Z 0-9 . _ -`, not starting with a dot. It becomes part of a file name.
#[must_use]
pub fn shot_label_ok(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_SHOT_LABEL
        && !label.starts_with('.')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A play script as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    /// Short name, written into the trace.
    #[serde(default)]
    pub name: String,
    /// The steps, in order.
    pub steps: Vec<Step>,
}

/// One step. Exactly one action field is set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Do nothing for this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    /// Press and release a key or combo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub press: Option<String>,
    /// Hold a key or combo for `ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
    /// Press or hold length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    /// Move the mouse by `[dx, dy]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mouse_move: Option<[i32; 2]>,
    /// Move the mouse to normalized `[x, y]` (`0..=1000` permille) inside the game window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_at: Option<[u16; 2]>,
    /// Click a mouse button.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub click: Option<String>,
    /// Move to normalized `[x, y]` (`0..=1000` permille) inside the game window and click.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub click_at: Option<[u16; 2]>,
    /// Optional mouse button (`"left"` or `"right"`, default `"left"`) for `click_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
    /// Write a `script` event with this label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// Save a picture of the game window, named with this label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot: Option<String>,
    /// Run `steps` this many times.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<u32>,
    /// The steps `repeat` runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<Vec<Step>>,
}

/// What the player does at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionKind {
    /// Key down (virtual-key code).
    KeyDown(u32),
    /// Key up.
    KeyUp(u32),
    /// Relative mouse move.
    MouseMove(i32, i32),
    /// Move the mouse to normalized `[x, y]` (`0..=1000` permille) inside the game window.
    MouseMoveAt(u16, u16),
    /// Mouse button down (`false` left, `true` right).
    MouseDown(bool),
    /// Mouse button up.
    MouseUp(bool),
    /// A `script` event.
    Marker(String),
    /// A picture of the game window, with this label.
    Screenshot(String),
}

/// An action at a time, in ms from the start of the script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// When.
    pub at: u64,
    /// What.
    pub kind: ActionKind,
}

/// A script turned into a timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    /// The script's name.
    pub name: String,
    /// Actions in time order.
    pub actions: Vec<Action>,
    /// When the script ends.
    pub duration_ms: u64,
    /// Markers in the script, counting repeats.
    pub markers: usize,
    /// Screenshot steps in the script, counting repeats.
    pub screenshots: usize,
}

/// Parses and expands a script.
///
/// # Errors
/// Bad JSON, a step with no action or more than one, an unknown key name, nesting
/// deeper than [`MAX_DEPTH`], or a script longer than [`MAX_SCRIPT_MS`] or
/// [`MAX_ACTIONS`].
pub fn parse(json: &str) -> Result<Timeline, String> {
    let script: Script =
        serde_json::from_str(json).map_err(|e| format!("not a play script: {e}"))?;
    expand(&script)
}

/// Expands a script into a timeline.
///
/// # Errors
/// As [`parse`].
pub fn expand(script: &Script) -> Result<Timeline, String> {
    let mut t = Timeline {
        name: script.name.chars().take(200).collect(),
        actions: Vec::new(),
        duration_ms: 0,
        markers: 0,
        screenshots: 0,
    };
    let mut now = 0u64;
    walk(&script.steps, 0, "steps", &mut now, &mut t)?;
    t.duration_ms = now;
    Ok(t)
}

fn keys(combo: &str, at: &str) -> Result<Vec<u32>, String> {
    let ks: Vec<u32> = combo
        .split('+')
        .map(|k| key_code(k).ok_or_else(|| format!("{at}: unknown key '{}'", k.trim())))
        .collect::<Result<_, _>>()?;
    if ks.is_empty() || ks.len() > 4 {
        return Err(format!("{at}: a combo has 1 to 4 keys"));
    }
    Ok(ks)
}

fn push(t: &mut Timeline, at: u64, kind: ActionKind) -> Result<(), String> {
    if t.actions.len() >= MAX_ACTIONS {
        return Err(format!(
            "the script expands to more than {MAX_ACTIONS} actions"
        ));
    }
    t.actions.push(Action { at, kind });
    Ok(())
}

fn advance(now: &mut u64, by: u64) -> Result<(), String> {
    *now = now.saturating_add(by);
    if *now > MAX_SCRIPT_MS {
        return Err(format!(
            "the script runs longer than {} hours",
            MAX_SCRIPT_MS / 3_600_000
        ));
    }
    Ok(())
}

fn walk(
    steps: &[Step],
    depth: usize,
    path: &str,
    now: &mut u64,
    t: &mut Timeline,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{path}: repeat is nested deeper than {MAX_DEPTH}"));
    }
    for (i, s) in steps.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let set = [
            s.wait_ms.is_some(),
            s.press.is_some(),
            s.hold.is_some(),
            s.mouse_move.is_some(),
            s.move_at.is_some(),
            s.click.is_some(),
            s.click_at.is_some(),
            s.marker.is_some(),
            s.screenshot.is_some(),
            s.repeat.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set != 1 {
            return Err(format!(
                "{at}: a step needs exactly one of wait_ms, press, hold, mouse_move, move_at, click, click_at, marker, screenshot, repeat"
            ));
        }
        if s.ms.is_some() && s.press.is_none() && s.hold.is_none() {
            return Err(format!("{at}: ms goes with press or hold"));
        }
        if s.button.is_some() && s.click_at.is_none() {
            return Err(format!("{at}: button goes with click_at"));
        }
        if s.steps.is_some() != s.repeat.is_some() {
            return Err(format!("{at}: steps goes with repeat"));
        }
        if let Some(ms) = s.wait_ms {
            advance(now, ms)?;
        } else if let Some(combo) = s.press.as_deref().or(s.hold.as_deref()) {
            let ms = match (s.hold.is_some(), s.ms) {
                (true, None) => return Err(format!("{at}: hold needs ms")),
                (_, Some(ms)) => ms,
                (false, None) => DEFAULT_PRESS_MS,
            };
            let ks = keys(combo, &at)?;
            for &k in &ks {
                push(t, *now, ActionKind::KeyDown(k))?;
            }
            advance(now, ms)?;
            for &k in ks.iter().rev() {
                push(t, *now, ActionKind::KeyUp(k))?;
            }
        } else if let Some([dx, dy]) = s.mouse_move {
            push(t, *now, ActionKind::MouseMove(dx, dy))?;
        } else if let Some([u, v]) = s.move_at {
            if u > NORM_MAX || v > NORM_MAX {
                return Err(format!(
                    "{at}: move_at coordinates must be 0..={NORM_MAX}, not [{u}, {v}]"
                ));
            }
            push(t, *now, ActionKind::MouseMoveAt(u, v))?;
        } else if let Some(b) = s.click.as_deref() {
            let right = match b.to_ascii_lowercase().as_str() {
                "left" => false,
                "right" => true,
                other => return Err(format!("{at}: click is left or right, not {other}")),
            };
            push(t, *now, ActionKind::MouseDown(right))?;
            advance(now, DEFAULT_PRESS_MS)?;
            push(t, *now, ActionKind::MouseUp(right))?;
        } else if let Some([u, v]) = s.click_at {
            if u > NORM_MAX || v > NORM_MAX {
                return Err(format!(
                    "{at}: click_at coordinates must be 0..={NORM_MAX}, not [{u}, {v}]"
                ));
            }
            let right = match s
                .button
                .as_deref()
                .unwrap_or("left")
                .to_ascii_lowercase()
                .as_str()
            {
                "left" => false,
                "right" => true,
                other => return Err(format!("{at}: button is left or right, not {other}")),
            };
            push(t, *now, ActionKind::MouseMoveAt(u, v))?;
            advance(now, CLICK_AT_SETTLE_MS)?;
            push(t, *now, ActionKind::MouseDown(right))?;
            advance(now, DEFAULT_PRESS_MS)?;
            push(t, *now, ActionKind::MouseUp(right))?;
        } else if let Some(label) = &s.marker {
            let label: String = label.chars().take(100).collect();
            if label.trim().is_empty() {
                return Err(format!("{at}: marker needs a label"));
            }
            t.markers += 1;
            push(t, *now, ActionKind::Marker(label))?;
        } else if let Some(label) = &s.screenshot {
            if !shot_label_ok(label) {
                return Err(format!(
                    "{at}: a screenshot label is 1 to {MAX_SHOT_LABEL} of a-z A-Z 0-9 . _ -"
                ));
            }
            t.screenshots += 1;
            push(t, *now, ActionKind::Screenshot(label.clone()))?;
        } else if let (Some(n), Some(inner)) = (s.repeat, &s.steps) {
            for _ in 0..n {
                walk(inner, depth + 1, &format!("{at}.steps"), now, t)?;
            }
        }
    }
    Ok(())
}

/// Why an AI-run script may not press `keys` together, if it may not: the keys that
/// Windows or a store overlay handles before the game does, and the developer's key.
fn ai_key_problem(keys: &[u32]) -> Option<&'static str> {
    let has = |k: &[u32]| keys.iter().any(|x| k.contains(x));
    let alt = has(&[0x12, 0xA4, 0xA5]);
    let ctrl = has(&[0x11, 0xA2, 0xA3]);
    let shift = has(&[0x10, 0xA0, 0xA1]);
    if keys.iter().any(|k| !(0x01..=0xFE).contains(k)) {
        Some("it is not a keyboard key or a mouse button")
    } else if has(&[0x5B, 0x5C]) {
        Some("the Windows key leaves the game")
    } else if has(&[0x13]) {
        Some("Pause is the developer's key: it marks moments in the trace and starts a script")
    } else if has(&[0x5F]) {
        Some("the Sleep key suspends the PC")
    } else if has(&[0x2C]) {
        Some("Print Screen opens the Windows screenshot tool")
    } else if keys.iter().any(|k| (0xA6..=0xB7).contains(k)) {
        Some("browser, media and app keys start other programs")
    } else if alt && has(&[0x09, 0x1B]) {
        Some("Alt+Tab and Alt+Esc switch to another window")
    } else if alt && has(&[0x73]) {
        Some("Alt+F4 closes the game: the harness ends the session")
    } else if ctrl && has(&[0x1B]) {
        Some("Ctrl+Esc opens the Start menu, and with Shift the Task Manager")
    } else if ctrl && alt && has(&[0x2E]) {
        Some("Ctrl+Alt+Delete leaves the game")
    } else if shift && has(&[0x09]) {
        Some("Shift+Tab opens the Steam or GOG overlay")
    } else if shift && has(&[0x72]) {
        Some("Shift+F3 opens the Epic overlay")
    } else {
        None
    }
}

/// Checks the steps of a script an AI model runs with nobody at the controls: every
/// key must stay inside the game.
///
/// # Errors
/// Names the first step that presses the Windows key, Pause (the developer's
/// key), Sleep, Print Screen, a browser, media or app-launch key, something that is
/// not a key at all, or one of the combos Alt+Tab, Alt+Esc, Alt+F4, Ctrl+Esc,
/// Ctrl+Alt+Delete, Shift+Tab and Shift+F3; or a step with an unknown key.
pub fn check_ai_input(steps: &[Step]) -> Result<(), String> {
    fn walk(steps: &[Step], path: &str) -> Result<(), String> {
        for (i, s) in steps.iter().enumerate() {
            let at = format!("{path}[{i}]");
            if let Some(combo) = s.press.as_deref().or(s.hold.as_deref()) {
                if let Some(why) = ai_key_problem(&keys(combo, &at)?) {
                    return Err(format!("{at}: {combo} is not allowed: {why}"));
                }
            }
            if let Some(inner) = &s.steps {
                walk(inner, &format!("{at}.steps"))?;
            }
        }
        Ok(())
    }
    walk(steps, "steps")
}

/// One step in words, for a person or a model reading a script: `press M`,
/// `hold SHIFT+W for 2000 ms`, `wait 500 ms`.
#[must_use]
pub fn describe(step: &Step) -> String {
    if let Some(ms) = step.wait_ms {
        format!("wait {ms} ms")
    } else if let Some(k) = &step.press {
        match step.ms {
            Some(ms) => format!("press {k} for {ms} ms"),
            None => format!("press {k}"),
        }
    } else if let Some(k) = &step.hold {
        format!("hold {k} for {} ms", step.ms.unwrap_or(0))
    } else if let Some([dx, dy]) = step.mouse_move {
        format!("move the mouse by {dx}, {dy}")
    } else if let Some([u, v]) = step.move_at {
        format!("move the mouse to ({u}, {v})/1000 of the game window")
    } else if let Some(b) = &step.click {
        format!("click the {b} mouse button")
    } else if let Some([u, v]) = step.click_at {
        let btn = step.button.as_deref().unwrap_or("left");
        format!("click the {btn} mouse button at ({u}, {v})/1000 of the game window")
    } else if let Some(m) = &step.marker {
        format!("marker {m}")
    } else if let Some(label) = &step.screenshot {
        format!("take a screenshot ({label})")
    } else if let (Some(n), Some(inner)) = (step.repeat, &step.steps) {
        let inner: Vec<String> = inner.iter().map(describe).collect();
        format!("{n} times: {}", inner.join(", "))
    } else {
        "nothing".to_owned()
    }
}
