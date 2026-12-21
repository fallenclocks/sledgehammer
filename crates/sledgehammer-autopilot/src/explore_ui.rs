//! Auto-bootstrapping `run-directions` via safe UI exploration (`Step::ExploreUi`).
//!
//! Probes a bounded list of non-destructive UI keys (such as `M`, `I`, `J`, `TAB`, `B`, `K`),
//! measures visual screenshot deltas against a baseline frame, tests whether the same key or
//! `ESC` restores the baseline screen, and synthesizes a schema-valid
//! `sledgehammer.run-directions/1` draft with standard `never` safety rules.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sledgehammer_discover::run_directions::{Directions, DIRECTIONS_SCHEMA};

/// Default non-destructive menu/UI probe keys for single-player PC games.
pub const DEFAULT_PROBE_KEYS: &[&str] = &["M", "I", "J", "TAB", "B", "K"];
/// Maximum number of probe keys allowed in one `explore_ui` step.
pub const MAX_EXPLORE_KEYS: usize = 8;
/// Shortest settle wait after a probe key press, in milliseconds.
pub const MIN_EXPLORE_SETTLE_MS: u64 = 100;
/// Longest settle wait after a probe key press, in milliseconds.
pub const MAX_EXPLORE_SETTLE_MS: u64 = 5_000;
/// Default settle wait after a probe key press, in milliseconds.
pub const DEFAULT_EXPLORE_SETTLE_MS: u64 = 700;
/// Default normalized screenshot delta ratio required to call a screen visibly changed.
pub const DEFAULT_MIN_DELTA_RATIO: f64 = 0.02;
/// Output file name written inside `<run>/recipes/`.
pub const DRAFT_DIRECTIONS_FILE: &str = "draft-directions.json";

/// Validates and normalizes one candidate UI exploration key.
///
/// Refuses modifiers, OS/window keys, function keys (which frequently bind quick-save /
/// quick-load or Alt+F4), `ESC` (reserved for recovery), `ENTER`/`SPACE`/`DELETE`, and raw
/// `VK_*` codes. Only single ASCII letters `A`..=`Z` and `TAB` are accepted.
///
/// # Errors
/// Returns a plain-English refusal when `raw` is not an allowed non-destructive probe key.
pub fn validate_probe_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err("probe key must be non-empty without surrounding whitespace".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "TAB" {
        return Ok(upper);
    }
    if upper.len() == 1 && upper.as_bytes()[0].is_ascii_uppercase() {
        return Ok(upper);
    }
    Err(format!(
        "probe key {raw:?} is not allowed for automatic UI exploration (only single letters A-Z and TAB are permitted)"
    ))
}

/// Computes a normalized `[0.0, 1.0]` visual delta ratio between two base64-encoded
/// screenshots. Equal frames return `0.0`; completely distinct frames approach `1.0`.
#[must_use]
pub fn screenshot_delta_ratio(a_b64: &str, b_b64: &str) -> f64 {
    let a = a_b64.as_bytes();
    let b = b_b64.as_bytes();
    let max_len = a.len().max(b.len());
    if max_len == 0 {
        return 0.0;
    }
    let min_len = a.len().min(b.len());
    let mut diffs = max_len - min_len;
    for i in 0..min_len {
        if a[i] != b[i] {
            diffs += 1;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    {
        diffs as f64 / max_len as f64
    }
}

/// Result of probing one candidate key against a live baseline screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeObservation {
    /// Normalized key name (e.g. `"M"`, `"B"`, `"TAB"`).
    pub key: String,
    /// Whether pressing `key` visibly changed the screen beyond the threshold.
    pub changed_from_baseline: bool,
    /// Measured normalized visual delta ratio against the baseline frame.
    pub delta_ratio: f64,
    /// Whether pressing `key` a second time returned the screen to baseline.
    pub toggled_by_same_key: bool,
    /// Whether pressing `ESC` returned the screen to baseline.
    pub recovered_via_esc: bool,
}

impl ProbeObservation {
    /// Whether this key discovered a safely reversible UI screen transition.
    #[must_use]
    pub const fn is_reversible_transition(&self) -> bool {
        self.changed_from_baseline && (self.toggled_by_same_key || self.recovered_via_esc)
    }
}

fn safe_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '-' | '_' | ' ' | '.') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "auto-explored".to_owned()
    } else {
        trimmed
    }
}

/// Synthesizes a validated `sledgehammer.run-directions/1` document from safe UI probe
/// observations.
///
/// Every emitted document includes standing safety `never` rules, a baseline `start` state,
/// `idle` and `back` (`ESC`) actions, `boot_skip: ["back"]`, open/close action pairs for
/// every reversible transition discovered, and paired wishes with `negative: "idle"` and
/// mutually competing control actions.
///
/// # Errors
/// Returns an error if the synthesized directions fail [`Directions::parse`] validation.
pub fn build_draft_directions(
    title: &str,
    exe: &str,
    baseline_state: &str,
    settle_ms: u64,
    observations: &[ProbeObservation],
) -> Result<Directions, String> {
    let id = format!("{}-draft", safe_slug(title));
    let baseline = if baseline_state.trim().is_empty() {
        "hud"
    } else {
        baseline_state.trim()
    };
    let mut states = vec![json!({
        "id": baseline,
        "looks_like": "Baseline in-game screen observed at the start of UI exploration."
    })];
    let mut actions = vec![
        json!({
            "id": "idle",
            "from": baseline,
            "to": baseline,
            "steps": [],
            "settle_ms": settle_ms
        }),
        json!({
            "id": "back",
            "from": "*",
            "to": "?",
            "steps": [{ "press": "ESC" }],
            "settle_ms": settle_ms
        }),
    ];

    let discovered: Vec<&ProbeObservation> = observations
        .iter()
        .filter(|o| o.is_reversible_transition())
        .collect();

    let mut open_ids: Vec<String> = Vec::with_capacity(discovered.len());
    for obs in &discovered {
        let slug = obs.key.to_ascii_lowercase();
        let state_id = format!("screen_{slug}");
        let open_id = format!("ui.{slug}.open");
        let close_id = format!("ui.{slug}.close");
        let close_key = if obs.toggled_by_same_key {
            obs.key.as_str()
        } else {
            "ESC"
        };
        states.push(json!({
            "id": state_id,
            "looks_like": format!("UI screen opened by pressing {} from {baseline} (auto-discovered).", obs.key),
        }));
        actions.push(json!({
            "id": open_id,
            "from": baseline,
            "to": state_id,
            "steps": [{ "press": obs.key }],
            "settle_ms": settle_ms
        }));
        actions.push(json!({
            "id": close_id,
            "from": state_id,
            "to": baseline,
            "steps": [{ "press": close_key }],
            "settle_ms": settle_ms
        }));
        open_ids.push(open_id);
    }

    let mut wishes = Vec::with_capacity(open_ids.len());
    for open_id in &open_ids {
        let competing: Vec<String> = open_ids
            .iter()
            .filter(|other| *other != open_id)
            .take(3)
            .cloned()
            .collect();
        wishes.push(json!({
            "id": open_id,
            "action": open_id,
            "repeats": 3,
            "negative": "idle",
            "competing": competing,
            "note": "Auto-discovered reversible UI transition from explore_ui."
        }));
    }

    let doc = json!({
        "schema": DIRECTIONS_SCHEMA,
        "id": id,
        "version": 1,
        "maintained_in": "auto-generated draft from sledgehammer explore_ui (review before committing)",
        "game": {
            "title": safe_slug(title),
            "exe": if exe.trim().is_empty() { "game.exe" } else { exe.trim() }
        },
        "mode": "Single player.",
        "never": [
            "Never delete saves, start a new game, or open online, store, or account menus.",
            "Never change graphics, resolution, or fullscreen settings."
        ],
        "states": states,
        "start": baseline,
        "boot": baseline,
        "boot_skip": ["back"],
        "actions": actions,
        "wishes": wishes,
        "values": []
    });

    let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    Directions::parse(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_key_validation_accepts_safe_keys_and_refuses_hazards() {
        for ok in ["m", "M", "I", "tab", "B"] {
            assert!(validate_probe_key(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "ESC", "F4", "F5", "F9", "ALT+F4", "CTRL+C", "ENTER", "SPACE", "DELETE", "PAUSE",
            "VK_0x5B", " M ",
        ] {
            assert!(validate_probe_key(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn screenshot_delta_ratio_is_zero_for_equal_and_positive_for_different() {
        assert!((screenshot_delta_ratio("AAAA", "AAAA") - 0.0).abs() < 1e-9);
        assert!(screenshot_delta_ratio("AAAA", "ABBB") > 0.5);
    }

    #[test]
    fn build_draft_directions_emits_schema_valid_directions_with_competing_wishes() {
        let obs = vec![
            ProbeObservation {
                key: "M".into(),
                changed_from_baseline: true,
                delta_ratio: 0.45,
                toggled_by_same_key: true,
                recovered_via_esc: false,
            },
            ProbeObservation {
                key: "I".into(),
                changed_from_baseline: false,
                delta_ratio: 0.0,
                toggled_by_same_key: false,
                recovered_via_esc: false,
            },
            ProbeObservation {
                key: "B".into(),
                changed_from_baseline: true,
                delta_ratio: 0.52,
                toggled_by_same_key: false,
                recovered_via_esc: true,
            },
        ];
        let d = build_draft_directions("Sample RPG", "Sample.exe", "hud", 500, &obs).unwrap();
        assert_eq!(d.start, "hud");
        assert_eq!(d.boot_skip, vec!["back"]);
        assert_eq!(d.states.len(), 3); // hud + screen_m + screen_b
        assert_eq!(d.wishes.len(), 2);
        assert_eq!(d.wishes[0].id, "ui.m.open");
        assert_eq!(d.wishes[0].competing, vec!["ui.b.open"]);
        assert_eq!(d.wishes[1].id, "ui.b.open");
        assert_eq!(d.wishes[1].competing, vec!["ui.m.open"]);
        assert_eq!(
            d.action("ui.m.close").unwrap().steps[0].press.as_deref(),
            Some("M")
        );
        assert_eq!(
            d.action("ui.b.close").unwrap().steps[0].press.as_deref(),
            Some("ESC")
        );
    }
}
