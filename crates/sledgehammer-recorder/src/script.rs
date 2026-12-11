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
//! (relative `[dx, dy]`), `click` (`left` or `right`), `marker` (a label), or `repeat`
//! (`steps` that many times). Key names are those of the trace tools (`W`, `SPACE`,
//! `SHIFT`, `MOUSE_LEFT`, `F5`, ...).

use serde::{Deserialize, Serialize};
use sledgehammer_trace::query::key_code;

/// Longest a script may run.
pub const MAX_SCRIPT_MS: u64 = 8 * 60 * 60 * 1000;
/// Most actions a script may expand to.
pub const MAX_ACTIONS: usize = 100_000;
/// Deepest `repeat` nesting.
pub const MAX_DEPTH: usize = 4;
/// Default press length.
pub const DEFAULT_PRESS_MS: u64 = 80;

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
    /// Click a mouse button.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub click: Option<String>,
    /// Write a `script` event with this label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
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
    /// Mouse button down (`false` left, `true` right).
    MouseDown(bool),
    /// Mouse button up.
    MouseUp(bool),
    /// A `script` event.
    Marker(String),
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
            s.click.is_some(),
            s.marker.is_some(),
            s.repeat.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set != 1 {
            return Err(format!(
                "{at}: a step needs exactly one of wait_ms, press, hold, mouse_move, click, marker, repeat"
            ));
        }
        if s.ms.is_some() && s.press.is_none() && s.hold.is_none() {
            return Err(format!("{at}: ms goes with press or hold"));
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
        } else if let Some(b) = s.click.as_deref() {
            let right = match b.to_ascii_lowercase().as_str() {
                "left" => false,
                "right" => true,
                other => return Err(format!("{at}: click is left or right, not {other}")),
            };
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
        } else if let (Some(n), Some(inner)) = (s.repeat, &s.steps) {
            for _ in 0..n {
                walk(inner, depth + 1, &format!("{at}.steps"), now, t)?;
            }
        }
    }
    Ok(())
}
