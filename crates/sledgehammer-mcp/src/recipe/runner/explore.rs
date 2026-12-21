//! Auto-bootstrapping `run-directions` UI exploration runner (`Step::ExploreUi`, Wave 4C).
//!
//! Takes a baseline screenshot, seeds probe keys from offline `input_bindings` + defaults,
//! probes each allowed safe key one at a time over the live link, compares screens via
//! 64-bit `dhash` layout distance (immune to animated 3D worlds, with base64 delta fallback),
//! optionally crawls sub-tabs (`Q`/`E`) and records passive canary hits per screen, verifies
//! toggle-back or `ESC` recovery, and writes a validated `sledgehammer.run-directions/1`
//! draft JSON into `<run>/recipes/draft-directions.json`.

use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::explore_ui::{
    build_draft_directions, dhash_distance, screenshot_delta_ratio, seed_probe_keys,
    validate_probe_key, ProbeObservation, SubTabObservation, DEFAULT_EXPLORE_SETTLE_MS,
    DEFAULT_MIN_DELTA_RATIO, DEFAULT_MIN_DHASH_BITS, DEFAULT_SUBTAB_KEYS, DRAFT_DIRECTIONS_FILE,
};
use sledgehammer_autopilot::journal::{hash_value, NewEntry, Status};
use sledgehammer_autopilot::recipe::{Step, EXPLORE_UI_LINE, RESULTS_DIR};
use sledgehammer_autopilot::rundir::write_json_atomic;
use sledgehammer_autopilot::screen::LIVE_STAGE;
use sledgehammer_discover::goals_ops::parse_rva_value;

use super::{Runner, Stop};

pub(super) struct ExploreParams<'a> {
    pub keys: &'a [String],
    pub settle_ms: Option<u64>,
    pub min_delta_ratio: Option<f64>,
    pub min_dhash_bits: Option<u32>,
    pub probe_subtabs: bool,
    pub subtab_keys: &'a [String],
    pub canary_rvas: &'a [String],
}

struct ShotSample {
    jpeg_base64: String,
    fingerprint: Option<String>,
}

fn compare_samples(
    a: &ShotSample,
    b: &ShotSample,
    min_dhash_bits: u32,
    min_delta: f64,
) -> (bool, Option<u32>, f64) {
    let delta_ratio = screenshot_delta_ratio(&a.jpeg_base64, &b.jpeg_base64);
    let dhash_bits = match (a.fingerprint.as_deref(), b.fingerprint.as_deref()) {
        (Some(fa), Some(fb)) => dhash_distance(fa, fb),
        _ => None,
    };
    let changed = match dhash_bits {
        Some(bits) => bits >= min_dhash_bits,
        None => delta_ratio >= min_delta,
    };
    (changed, dhash_bits, delta_ratio)
}

impl Runner<'_> {
    pub(super) fn explore_ui(
        &mut self,
        path: &str,
        step: &Step,
        params: &ExploreParams<'_>,
    ) -> Result<Value, Stop> {
        let goal_id = self.recipe.goal.clone();
        let started = {
            let Some(mode) = self.server.autopilot.as_ref() else {
                return Err(Stop::failed("explore_ui runs only in an Autopilot run"));
            };
            mode.journal()
                .append(
                    NewEntry::new(LIVE_STAGE, EXPLORE_UI_LINE, Status::Started)
                        .tool("run_recipe")
                        .goal(Some(&goal_id))
                        .inputs(hash_value(&json!(step))),
                )
                .map_err(|e| Stop::failed(format!("the run journal cannot be written ({e})")))?
        };

        let result = self.run_explore_ui(params);
        let (status, note) = match &result {
            Ok(_) => (Status::Done, "done"),
            Err(stop) => (
                if stop.refused {
                    Status::Refused
                } else {
                    Status::Failed
                },
                if stop.refused { "refused" } else { "failed" },
            ),
        };
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::ending(&started, status)
                    .outputs(hash_value(&json!({ "outcome": note, "step": path })))
                    .note(note),
            );
        }
        result
    }

    fn run_explore_ui(&mut self, params: &ExploreParams<'_>) -> Result<Value, Stop> {
        let status = self.call("live_session_status", &json!({}))?;
        if status.get("up").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed("no live session is up for explore_ui"));
        }
        let settle_ms = params.settle_ms.unwrap_or(DEFAULT_EXPLORE_SETTLE_MS);
        let min_delta = params.min_delta_ratio.unwrap_or(DEFAULT_MIN_DELTA_RATIO);
        let min_dhash_bits = params.min_dhash_bits.unwrap_or(DEFAULT_MIN_DHASH_BITS);
        let install_root = self.server.autopilot.as_ref().and_then(|mode| {
            let exe = &mode.mission().game.exe;
            exe.parent()
                .and_then(|p| p.parent())
                .filter(|p| p.is_dir())
                .or_else(|| exe.parent())
                .map(std::path::Path::to_path_buf)
        });
        let keys = seed_probe_keys(install_root.as_deref(), params.keys).map_err(Stop::refused)?;
        let subtab_keys: Vec<String> = if !params.probe_subtabs {
            Vec::new()
        } else if params.subtab_keys.is_empty() {
            DEFAULT_SUBTAB_KEYS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            params
                .subtab_keys
                .iter()
                .map(|k| validate_probe_key(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(Stop::refused)?
        };

        let canary_rvas: Vec<u32> = params
            .canary_rvas
            .iter()
            .map(|raw| {
                parse_rva_value(&Value::String(raw.clone()))
                    .filter(|&r| r > 0)
                    .ok_or_else(|| Stop::refused(format!("invalid explore_ui canary_rva {raw:?}")))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut canaries_armed = false;
        if !canary_rvas.is_empty() {
            let session = self
                .server
                .live_session
                .as_mut()
                .ok_or_else(|| Stop::failed("no live session is running"))?;
            session
                .ask(&json!({ "cmd": "canary_arm", "rvas": canary_rvas }))
                .map_err(|e| Stop::failed(format!("explore_ui canary_arm failed: {e}")))?;
            canaries_armed = true;
        }

        let probe_res = self.probe_ui_loop(
            &keys,
            &subtab_keys,
            settle_ms,
            min_dhash_bits,
            min_delta,
            canaries_armed,
        );

        if canaries_armed {
            if let Some(session) = self.server.live_session.as_mut() {
                let _ = session.ask(&json!({ "cmd": "canary_disarm" }));
            }
        }
        let observations = probe_res?;

        let (title, exe, draft_path) = {
            let mode = self
                .server
                .autopilot
                .as_ref()
                .ok_or_else(|| Stop::failed("explore_ui runs only in an Autopilot run"))?;
            let exe_name = mode
                .mission()
                .game
                .exe
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("game.exe")
                .to_owned();
            let title = self.d.game.title.clone();
            let path = mode
                .run_path()
                .join(RESULTS_DIR)
                .join(DRAFT_DIRECTIONS_FILE);
            (title, exe_name, path)
        };

        let draft = build_draft_directions(
            &title,
            &exe,
            &self.recipe.session.screen,
            settle_ms,
            &observations,
        )
        .map_err(|e| Stop::failed(format!("could not build draft directions: {e}")))?;
        write_json_atomic(&draft_path, &draft)
            .map_err(|e| Stop::failed(format!("could not write draft directions: {e}")))?;

        let discovered: Vec<&str> = observations
            .iter()
            .filter(|o| o.is_reversible_transition())
            .map(|o| o.key.as_str())
            .collect();
        let used_dhash = observations.iter().any(|o| o.dhash_bits.is_some());
        Ok(json!({
            "probed_keys": observations.len(),
            "discovered_keys": discovered,
            "discovered_wishes": draft.wishes.len(),
            "used_dhash": used_dhash,
            "observations": observations,
            "draft_directions_file": format!("{RESULTS_DIR}/{DRAFT_DIRECTIONS_FILE}"),
        }))
    }

    fn probe_ui_loop(
        &mut self,
        keys: &[String],
        subtab_keys: &[String],
        settle_ms: u64,
        min_dhash_bits: u32,
        min_delta: f64,
        canaries_armed: bool,
    ) -> Result<Vec<ProbeObservation>, Stop> {
        let baseline = self.capture_shot("explore-baseline")?;
        let mut observations = Vec::with_capacity(keys.len());

        for key in keys {
            self.check_explore_guard()?;
            if canaries_armed {
                let _ = self.read_and_reset_canaries();
            }
            self.send_single_key(key, settle_ms)?;
            self.sleep(Duration::from_millis(settle_ms));
            let after_open = self.capture_shot(&format!("explore-{}", key.to_ascii_lowercase()))?;
            let canary_hits = if canaries_armed {
                self.read_and_reset_canaries()
            } else {
                Vec::new()
            };
            let (changed, dhash_bits, delta) =
                compare_samples(&baseline, &after_open, min_dhash_bits, min_delta);
            let mut toggled_by_same_key = false;
            let mut recovered_via_esc = false;
            let mut sub_tabs = Vec::new();

            if changed {
                if !subtab_keys.is_empty() {
                    let mut prev_tab: Option<ShotSample> = None;
                    for tab_key in subtab_keys {
                        self.check_explore_guard()?;
                        self.send_single_key(tab_key, settle_ms)?;
                        self.sleep(Duration::from_millis(settle_ms));
                        let shot = self.capture_shot(&format!(
                            "explore-{}-tab-{}",
                            key.to_ascii_lowercase(),
                            tab_key.to_ascii_lowercase()
                        ))?;
                        let current_parent = prev_tab.as_ref().unwrap_or(&after_open);
                        let (tab_changed, tab_bits, tab_delta) =
                            compare_samples(current_parent, &shot, min_dhash_bits, min_delta);
                        let (still_off_base, _, _) =
                            compare_samples(&baseline, &shot, min_dhash_bits, min_delta);
                        sub_tabs.push(SubTabObservation {
                            key: tab_key.clone(),
                            changed_from_parent: tab_changed && still_off_base,
                            dhash_bits: tab_bits,
                            delta_ratio: tab_delta,
                        });
                        if !still_off_base {
                            break;
                        }
                        prev_tab = Some(shot);
                    }
                }

                // First try pressing the same key again to detect toggleable UI menus.
                self.send_single_key(key, settle_ms)?;
                self.sleep(Duration::from_millis(settle_ms));
                let after_toggle =
                    self.capture_shot(&format!("explore-{}-toggle", key.to_ascii_lowercase()))?;
                let (still_changed, _, _) =
                    compare_samples(&baseline, &after_toggle, min_dhash_bits, min_delta);
                if !still_changed {
                    toggled_by_same_key = true;
                } else {
                    // Fall back to ESC recovery.
                    self.send_single_key("ESC", settle_ms)?;
                    self.sleep(Duration::from_millis(settle_ms));
                    let after_esc =
                        self.capture_shot(&format!("explore-{}-esc", key.to_ascii_lowercase()))?;
                    let (esc_still_changed, _, _) =
                        compare_samples(&baseline, &after_esc, min_dhash_bits, min_delta);
                    if !esc_still_changed {
                        recovered_via_esc = true;
                    }
                }
            }

            observations.push(ProbeObservation {
                key: key.clone(),
                changed_from_baseline: changed,
                delta_ratio: delta,
                dhash_bits,
                screen_dhash: changed.then_some(after_open.fingerprint).flatten(),
                toggled_by_same_key,
                recovered_via_esc,
                sub_tabs,
                canary_hits,
            });
        }
        Ok(observations)
    }

    fn read_and_reset_canaries(&mut self) -> Vec<u32> {
        let Some(session) = self.server.live_session.as_mut() else {
            return Vec::new();
        };
        let Ok(reply) = session.ask(&json!({ "cmd": "canary_read", "reset": true })) else {
            return Vec::new();
        };
        reply
            .get("counts")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let hits = item.get("hits").and_then(Value::as_u64).unwrap_or(0);
                        let rva = item
                            .get("rva")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok())?;
                        (hits > 0).then_some(rva)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn check_explore_guard(&mut self) -> Result<(), Stop> {
        let Some(mode) = self.server.autopilot.as_ref() else {
            return Ok(());
        };
        if mode.run_path().join("stop").exists() {
            return Err(Stop::refused("stop flag is set; halting explore_ui"));
        }
        Ok(())
    }

    fn capture_shot(&mut self, label: &str) -> Result<ShotSample, Stop> {
        let session = self
            .server
            .live_session
            .as_mut()
            .ok_or_else(|| Stop::failed("no live session is running"))?;
        let reply = session
            .ask(&json!({
                "cmd": "screenshot",
                "label": label,
                "inline": true,
            }))
            .map_err(|e| Stop::failed(format!("explore_ui screenshot failed: {e}")))?;
        let jpeg_base64 = reply
            .get("jpeg_base64")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Stop::failed("explore_ui screenshot reply missing jpeg_base64"))?;
        let fingerprint = reply
            .get("fingerprint")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(ShotSample {
            jpeg_base64,
            fingerprint,
        })
    }

    fn send_single_key(&mut self, key: &str, settle_ms: u64) -> Result<(), Stop> {
        let script = json!({
            "name": format!("explore_{key}"),
            "steps": [
                { "press": key },
                { "wait_ms": settle_ms.min(500) }
            ]
        });
        let session = self
            .server
            .live_session
            .as_mut()
            .ok_or_else(|| Stop::failed("no live session is running"))?;
        let _ = session
            .ask(&json!({ "cmd": "play", "script": script }))
            .map_err(|e| Stop::failed(format!("explore_ui key {key:?} play failed: {e}")))?;
        Ok(())
    }
}
