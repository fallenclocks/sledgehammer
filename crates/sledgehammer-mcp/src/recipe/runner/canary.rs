//! The `canary` step (AP-17): autonomous live behavioral verification of candidate
//! functions using passive, ABI-agnostic x64 execution canaries.
//!
//! Arms temporary hit-counting stubs on the active `Function` candidate RVA (plus up to 3
//! optional rivals) inside the live game process, runs either:
//!
//! * `differential`: interleaved idle baselines, optional competing actions, and repeated
//!   positive actions (with optional screen verification and recovery); passes only when
//!   the candidate fires on every positive trial (`min_hits..=max_hits`), fires zero times
//!   on every idle and competing trial, and no rival matches the same clean differential;
//! * `cadence`: continuous firing-rate check over an idle observation window (`window_ms`);
//!   passes only when the candidate lands within `min_hits..=max_hits` without tying a
//!   rival.
//!
//! **Disarmed every time.** From the moment `canary_arm` succeeds, every exit path disarms
//! all canaries through the game's own link before settling deferred hazards, checking the
//! input guard, recording results, or returning. A disarm failure latches the stop flag,
//! journals `canary_disarm_failed` + `hazard`, and terminates the live session.
//!
//! On pass, the tool records both a goal-bound, build-bound `EvidenceKind::LiveCanary`
//! observation (`Lead -> ObservedLive`, `RoadClass::SemanticObserved`) and a matching
//! `ReplicationStrategy::LiveCanary` attempt attested `tool:mcp-live-canary@<version>`.
//! On failure or rival tie, only the `Failed`/`Inconclusive` replication attempt is
//! recorded and full per-trial counts are written to the private recipe result file.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{hash_value, NewEntry, Status, HAZARD_STEP};
use sledgehammer_autopilot::live_session::end_reason;
use sledgehammer_autopilot::recipe::{
    CanaryMode, FnRva, Step, CANARY_CHECK_LINE, CANARY_DISARM_FAILED_LINE, DEFAULT_CANARY_REPEATS,
    DEFAULT_CANARY_WINDOW_MS, MAX_CANARIES,
};
use sledgehammer_autopilot::rundir::Flag;
use sledgehammer_autopilot::screen::LIVE_STAGE;
use sledgehammer_discover::approvals::{
    record_checked_replication_attempt, NewReplicationAttempt, ReplicationOutcome,
    ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{EvidenceItem, EvidenceKind, EvidenceStance};
use sledgehammer_discover::run_directions::{Action, UNKNOWN_STATE};
use sledgehammer_scan::TargetKind;

use super::{Runner, Stop};

/// Attempts to disarm armed canaries before giving up and latching a stop hazard.
const DISARM_TRIES: u32 = 3;
const DISARM_RETRY_WAIT: Duration = Duration::from_millis(250);

const DISARM_FAILED_TEXT: &str = "the armed function canaries could not be disarmed, so the game process may still have temporary detours installed; the live session is ended and the run stops";

/// Input parameters unpacked from [`Step::Canary`].
pub(super) struct CanaryParams<'a> {
    pub(super) goal_id: Option<&'a str>,
    pub(super) candidate_rva: Option<FnRva>,
    pub(super) rivals: &'a [FnRva],
    pub(super) mode: CanaryMode,
    pub(super) action: Option<&'a str>,
    pub(super) after_action: Option<&'a str>,
    pub(super) competing: &'a [String],
    pub(super) expect_screen: Option<&'a str>,
    pub(super) repeats: Option<u32>,
    pub(super) window_ms: Option<u64>,
    pub(super) min_hits: Option<u64>,
    pub(super) max_hits: Option<u64>,
    /// The screen every trial starts on, when not `session.screen`.
    pub(super) home: Option<&'a str>,
}

/// Whether a canary check ended by measuring the candidate and finding against it: the
/// counters are gone, the evidence says so, and the session can go on.
pub(super) fn measured_against(word: &str) -> bool {
    matches!(
        word,
        "screen_mismatch"
            | "background_firing"
            | "competing_firing"
            | "positive_missed"
            | "rival_tie"
    )
}

/// One measured trial window while canaries were armed.
#[derive(Debug, Clone)]
struct Trial {
    round: u32,
    role: &'static str,
    action: Option<String>,
    screen: Option<String>,
    counts: BTreeMap<u32, u64>,
}

impl Trial {
    fn json(&self) -> Value {
        let counts: serde_json::Map<String, Value> = self
            .counts
            .iter()
            .map(|(rva, hits)| (format!("{rva:#x}"), json!(hits)))
            .collect();
        json!({
            "round": self.round,
            "role": self.role,
            "action": self.action,
            "screen": self.screen,
            "counts": Value::Object(counts),
        })
    }
}

/// Why an armed canary run exited early before completing all trials.
enum Abort {
    Hazard,
    Guard,
    Stop(Stop),
}

/// Private result record stored in `<run>/recipes/<goal>-<n>.json` (never in the journal).
#[derive(Default)]
struct Record {
    candidate_rva: Option<u32>,
    rivals: Vec<u32>,
    mode: &'static str,
    armed: bool,
    disarmed: Option<bool>,
    disarm_error: Option<String>,
    trials: Vec<Trial>,
    outcome: &'static str,
}

impl Record {
    fn json(&self, pass: u32, path: &str) -> Value {
        json!({
            "pass": pass,
            "step": path,
            "canary": {
                "candidate_rva": self.candidate_rva.map(|r| format!("{r:#x}")),
                "rivals": self.rivals.iter().map(|r| format!("{r:#x}")).collect::<Vec<_>>(),
                "mode": self.mode,
                "armed": self.armed,
                "disarmed": self.disarmed,
                "disarm_error": self.disarm_error,
                "trials": self.trials.iter().map(Trial::json).collect::<Vec<_>>(),
                "outcome": self.outcome,
            }
        })
    }
}

fn hits_in_band(hits: u64, min_hits: u64, max_hits: Option<u64>) -> bool {
    hits >= min_hits && max_hits.is_none_or(|hi| hits <= hi)
}

fn clean_differential(rva: u32, trials: &[Trial], min_hits: u64, max_hits: Option<u64>) -> bool {
    let mut saw_positive = false;
    for t in trials {
        let hits = t.counts.get(&rva).copied().unwrap_or(0);
        match t.role {
            "positive" => {
                saw_positive = true;
                if !hits_in_band(hits, min_hits, max_hits) {
                    return false;
                }
            }
            "idle" | "competing" if hits != 0 => return false,
            _ => {}
        }
    }
    saw_positive
}

fn clean_cadence(rva: u32, trials: &[Trial], min_hits: u64, max_hits: Option<u64>) -> bool {
    let mut saw_window = false;
    for t in trials {
        if t.role == "cadence" {
            saw_window = true;
            let hits = t.counts.get(&rva).copied().unwrap_or(0);
            if !hits_in_band(hits, min_hits, max_hits) {
                return false;
            }
        }
    }
    saw_window
}

impl Runner<'_> {
    /// Runs one passive function canary check (AP-17), journaling only digests and an
    /// outcome word while saving full per-trial counts to the private result file.
    pub(super) fn canary(
        &mut self,
        path: &str,
        step: &Step,
        params: &CanaryParams<'_>,
    ) -> Result<Value, Stop> {
        let goal = params
            .goal_id
            .map(str::to_owned)
            .unwrap_or_else(|| self.recipe.goal.clone());
        let started = {
            let Some(mode) = self.server.autopilot.as_ref() else {
                return Err(Stop::failed("a canary check runs only in an Autopilot run"));
            };
            mode.journal()
                .append(
                    NewEntry::new(LIVE_STAGE, CANARY_CHECK_LINE, Status::Started)
                        .tool("run_recipe")
                        .goal(Some(&goal))
                        .inputs(hash_value(&json!(step))),
                )
                .map_err(|e| {
                    Stop::failed(format!(
                        "the run journal cannot be written ({e}), so the canary check did not start"
                    ))
                })?
        };
        let mut rec = Record {
            mode: params.mode.as_str(),
            ..Record::default()
        };
        let result = self.canary_checked(&goal, params, &mut rec);
        let word = match &result {
            Ok(_) => "passed",
            Err(s) if rec.outcome.is_empty() => {
                if s.refused {
                    "refused"
                } else {
                    "failed"
                }
            }
            Err(_) => rec.outcome,
        };
        let status = match word {
            "passed" => Status::Done,
            "refused" => Status::Refused,
            _ => Status::Failed,
        };
        rec.outcome = word;
        self.canary_word = word;
        self.addresses.push(rec.json(self.pass, path));
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::ending(&started, status)
                    .outputs(hash_value(&json!({
                        "outcome": word,
                        "mode": rec.mode,
                        "disarmed": rec.disarmed,
                    })))
                    .note(word),
            );
        }
        result
    }

    fn canary_checked(
        &mut self,
        goal_id: &str,
        params: &CanaryParams<'_>,
        rec: &mut Record,
    ) -> Result<Value, Stop> {
        // 1. Resolve the active Function candidate RVA from goals.json.
        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let (active_rva, goal_kind) = {
            let goal = self
                .server
                .workspace
                .catalog_mut()
                .get(goal_id)
                .ok_or_else(|| Stop::failed(format!("unknown goal '{goal_id}'")))?;
            (goal.candidate.as_ref().and_then(|c| c.rva), goal.kind)
        };
        if goal_kind != TargetKind::Function {
            return Err(Stop::failed(format!(
                "goal '{goal_id}' is a {} goal; canary verifies Function goals only",
                goal_kind.as_str()
            )));
        }
        let cand_rva = match (params.candidate_rva.map(|r| r.0), active_rva) {
            (Some(explicit), Some(active)) if explicit != active => {
                return Err(Stop::failed(format!(
                    "candidate_rva {explicit:#x} does not match goal '{goal_id}' active candidate {active:#x}: propose_candidate first so the canary checks the active candidate"
                )));
            }
            (Some(explicit), Some(_)) => explicit,
            (None, Some(active)) => active,
            (_, None) => {
                return Err(Stop::failed(format!(
                    "goal '{goal_id}' has no active candidate RVA yet: propose_candidate before running a canary"
                )));
            }
        };
        let rivals: Vec<u32> = params.rivals.iter().map(|r| r.0).collect();
        if rivals.contains(&cand_rva) {
            return Err(Stop::failed(format!(
                "rival list contains candidate_rva {cand_rva:#x}"
            )));
        }
        let mut rvas = Vec::with_capacity(1 + rivals.len());
        rvas.push(cand_rva);
        rvas.extend_from_slice(&rivals);
        if rvas.len() > MAX_CANARIES {
            return Err(Stop::failed(format!(
                "canary can arm at most {MAX_CANARIES} functions (1 candidate + {} rivals)",
                MAX_CANARIES - 1
            )));
        }
        rec.candidate_rva = Some(cand_rva);
        rec.rivals.clone_from(&rivals);

        // 2. Fence check: never arm inside an opaque (packed/encrypted) range.
        if let Some(mode) = self.server.autopilot.as_ref() {
            for &rva in &rvas {
                for range in mode.fence().opaque_ranges() {
                    if range.start <= rva && rva < range.end {
                        rec.outcome = "refused";
                        return Err(Stop::refused(format!(
                            "canary RVA {rva:#x} lies inside an opaque code range ({:#x}..{:#x}); refused by fence",
                            range.start, range.end
                        )));
                    }
                }
            }
        }

        // 3. Verify Autopilot gates and live session status through the checked path before arming.
        let status = self.call("live_session_status", &json!({}))?;
        if status.get("up").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed("no live session is up for canary check"));
        }

        let window_ms = params.window_ms.unwrap_or(DEFAULT_CANARY_WINDOW_MS);
        let min_hits = params.min_hits.unwrap_or(1);
        let max_hits = params.max_hits;

        // Boot mode reads Stage-0 -> Stage-1 counts already captured before first Present
        // (no runtime detour needs to be armed or disarmed).
        if params.mode == CanaryMode::Boot {
            let counts = self.link_boot_canary_counts().map_err(|e| {
                rec.outcome = "boot_read_failed";
                Stop::failed(format!("cannot read boot_canary_counts from status: {e}"))
            })?;
            if !counts.contains_key(&cand_rva) {
                rec.outcome = "not_armed_at_boot";
                return Err(Stop::failed(format!(
                    "boot_canary_counts does not contain {cand_rva:#x}: pass boot_canaries=[\"{cand_rva:#x}\", ...] to live_session_start before running a boot canary"
                )));
            }
            rec.armed = true;
            rec.disarmed = Some(true);
            rec.trials.push(Trial {
                round: 1,
                role: "boot",
                action: None,
                screen: None,
                counts,
            });
            return self
                .evaluate_and_record(goal_id, cand_rva, &rivals, params, min_hits, max_hits, rec);
        }

        // 4. Arm canaries; from here on, every exit path disarms first.
        self.server.screen.deferred.clear();
        self.server.screen.defer_hazard = true;
        if let Err(e) = self.link_canary_arm(&rvas) {
            self.server.screen.defer_hazard = false;
            rec.outcome = "arm_failed";
            return Err(Stop::failed(format!("canary_arm failed: {e}")));
        }
        rec.armed = true;

        let run_result = match params.mode {
            CanaryMode::Cadence => self.run_cadence(window_ms, &mut rec.trials),
            CanaryMode::Differential => {
                self.run_differential(cand_rva, params, window_ms, &mut rec.trials)
            }
            CanaryMode::Boot => unreachable!(),
        };

        // 5. Guaranteed disarm on every exit path, before hazard/guard teardown.
        let disarmed = self.disarm_canaries();
        self.server.screen.defer_hazard = false;
        self.fresh = None;
        match disarmed {
            Ok(()) => rec.disarmed = Some(true),
            Err(e) => {
                rec.disarmed = Some(false);
                rec.disarm_error = Some(e);
                rec.outcome = "disarm_failed";
                return Err(self.canary_disarm_failed(goal_id));
            }
        }

        // 6. Settle deferred hazards and input guard now that all detours are gone.
        let hazard = self.server.settle_deferred_hazard();
        let guard_failed = hazard.is_none() && self.guard_failed();
        if guard_failed || matches!(run_result, Err(Abort::Guard)) {
            rec.outcome = "input_guard";
            return Err(self.canary_guard_stop());
        }
        if hazard.is_some() || matches!(run_result, Err(Abort::Hazard)) {
            rec.outcome = "hazard";
            let ended = hazard.as_ref().is_some_and(|h| h["ended"] == true);
            return Err(Stop::failed(format!(
                "a hazard appeared on screen during the canary check: all canaries were disarmed first; the run stops; session end confirmed: {ended}"
            )));
        }
        if let Err(Abort::Stop(mut stop)) = run_result {
            if let Err(e) = self.end_existing(end_reason::ENDED, "canary cancelled") {
                stop.why = format!("{}; session cleanup failed: {e}", stop.why);
            }
            rec.outcome = if stop.refused { "refused" } else { "failed" };
            return Err(Stop {
                why: format!("{}; all canaries were disarmed first", stop.why),
                ..stop
            });
        }

        // 7. Evaluate behavioral criteria and record attestation.
        self.evaluate_and_record(goal_id, cand_rva, &rivals, params, min_hits, max_hits, rec)
    }

    fn run_cadence(&mut self, window_ms: u64, trials: &mut Vec<Trial>) -> Result<(), Abort> {
        if self.guard_failed() {
            return Err(Abort::Guard);
        }
        self.link_canary_read(true)
            .map_err(|e| Abort::Stop(Stop::failed(format!("canary_read reset failed: {e}"))))?;
        self.sleep(Duration::from_millis(window_ms));
        if self.guard_failed() {
            return Err(Abort::Guard);
        }
        if !self.server.screen.deferred.is_empty() {
            return Err(Abort::Hazard);
        }
        let counts = self
            .link_canary_read(true)
            .map_err(|e| Abort::Stop(Stop::failed(format!("canary_read failed: {e}"))))?;
        trials.push(Trial {
            round: 1,
            role: "cadence",
            action: None,
            screen: self.believed.clone(),
            counts,
        });
        Ok(())
    }

    fn run_differential(
        &mut self,
        cand_rva: u32,
        params: &CanaryParams<'_>,
        window_ms: u64,
        trials: &mut Vec<Trial>,
    ) -> Result<(), Abort> {
        let pos_id = params
            .action
            .ok_or_else(|| Abort::Stop(Stop::failed("differential canary requires an action")))?;
        let pos_action = self.lookup_action(pos_id)?;
        let after_action = match params.after_action {
            Some(id) => Some(self.lookup_action(id)?),
            None => None,
        };
        let mut comp_actions = Vec::with_capacity(params.competing.len());
        for id in params.competing {
            comp_actions.push(self.lookup_action(id)?);
        }
        let home = params
            .home
            .map_or_else(|| self.recipe.session.screen.clone(), str::to_owned);
        let rounds = params.repeats.unwrap_or(DEFAULT_CANARY_REPEATS);

        for round in 1..=rounds {
            self.return_to_screen(&home)?;

            // (a) Idle negative trial: zero input during window_ms.
            self.check_abort()?;
            self.link_canary_read(true)
                .map_err(|e| Abort::Stop(Stop::failed(format!("canary_read reset failed: {e}"))))?;
            self.sleep(Duration::from_millis(window_ms));
            self.check_abort()?;
            let idle_counts = self
                .link_canary_read(true)
                .map_err(|e| Abort::Stop(Stop::failed(format!("canary_read failed: {e}"))))?;
            trials.push(Trial {
                round,
                role: "idle",
                action: None,
                screen: self.believed.clone(),
                counts: idle_counts,
            });

            // (b) Competing control trials.
            for comp in &comp_actions {
                trials.push(self.action_trial(
                    cand_rva,
                    round,
                    "competing",
                    comp,
                    &home,
                    window_ms,
                )?);
                self.return_to_screen(&home)?;
            }

            // (c) Positive action trial.
            trials.push(self.action_trial(
                cand_rva,
                round,
                "positive",
                &pos_action,
                &home,
                window_ms,
            )?);

            // (d) Optional explicit recovery action, then return to home screen.
            if let Some(after) = &after_action {
                let _ = self.act_under_canary(after)?;
            }
            self.return_to_screen(&home)?;
        }
        Ok(())
    }

    /// One trial: the canary counts of `action`, sent from `home`. A trial whose key the
    /// game ignored is done again, but only when the candidate did not run in it: a
    /// candidate that ran without the screen changing is evidence, and stays in the record.
    #[allow(clippy::too_many_arguments)]
    fn action_trial(
        &mut self,
        cand_rva: u32,
        round: u32,
        role: &'static str,
        action: &Action,
        home: &str,
        window_ms: u64,
    ) -> Result<Trial, Abort> {
        loop {
            self.return_to_screen(home)?;
            self.check_abort()?;
            self.link_canary_read(true)
                .map_err(|e| Abort::Stop(Stop::failed(format!("canary_read reset failed: {e}"))))?;
            let read = self.act_under_canary(action)?;
            self.sleep(Duration::from_millis(window_ms));
            self.check_abort()?;
            let counts = self
                .link_canary_read(true)
                .map_err(|e| Abort::Stop(Stop::failed(format!("canary_read failed: {e}"))))?;
            if read.ignored && counts.get(&cand_rva).copied().unwrap_or(0) == 0 {
                continue;
            }
            return Ok(Trial {
                round,
                role,
                action: Some(action.id.clone()),
                screen: Some(read.state),
                counts,
            });
        }
    }

    fn lookup_action(&self, id: &str) -> Result<Action, Abort> {
        self.d.action(id).cloned().ok_or_else(|| {
            Abort::Stop(Stop::failed(format!(
                "{id} is not an action of the directions"
            )))
        })
    }

    fn check_abort(&mut self) -> Result<(), Abort> {
        if !self.server.screen.deferred.is_empty() {
            return Err(Abort::Hazard);
        }
        if self.guard_failed() {
            return Err(Abort::Guard);
        }
        Ok(())
    }

    fn act_under_canary(&mut self, action: &Action) -> Result<super::ScreenRead, Abort> {
        match self.act(action) {
            Ok(read) => {
                if !self.server.screen.deferred.is_empty() {
                    return Err(Abort::Hazard);
                }
                Ok(read)
            }
            Err(stop) => {
                if self.rollback_guard_failed {
                    return Err(Abort::Guard);
                }
                if !self.server.screen.deferred.is_empty() {
                    return Err(Abort::Hazard);
                }
                Err(Abort::Stop(stop))
            }
        }
    }

    fn return_to_screen(&mut self, screen: &str) -> Result<(), Abort> {
        if self.believed.as_deref() == Some(screen) {
            return Ok(());
        }
        match self.goto(screen) {
            Ok(_) => {
                if !self.server.screen.deferred.is_empty() {
                    return Err(Abort::Hazard);
                }
                Ok(())
            }
            Err(stop) => {
                if self.rollback_guard_failed {
                    return Err(Abort::Guard);
                }
                if !self.server.screen.deferred.is_empty() {
                    return Err(Abort::Hazard);
                }
                Err(Abort::Stop(stop))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_and_record(
        &mut self,
        goal_id: &str,
        cand_rva: u32,
        rivals: &[u32],
        params: &CanaryParams<'_>,
        min_hits: u64,
        max_hits: Option<u64>,
        rec: &mut Record,
    ) -> Result<Value, Stop> {
        let (outcome, word, summary) = match params.mode {
            CanaryMode::Cadence => {
                let hits = rec
                    .trials
                    .first()
                    .and_then(|t| t.counts.get(&cand_rva).copied())
                    .unwrap_or(0);
                let cand_ok = clean_cadence(cand_rva, &rec.trials, min_hits, max_hits);
                let tied: Vec<u32> = rivals
                    .iter()
                    .copied()
                    .filter(|&r| clean_cadence(r, &rec.trials, min_hits, max_hits))
                    .collect();
                if !cand_ok {
                    (
                        ReplicationOutcome::Failed,
                        "cadence_missed",
                        format!(
                            "Cadence canary on {cand_rva:#x} recorded {hits} hit(s) (required {min_hits}..={}).",
                            max_hits.map_or_else(|| "inf".into(), |h| h.to_string())
                        ),
                    )
                } else if !tied.is_empty() {
                    (
                        ReplicationOutcome::Inconclusive,
                        "rival_tie",
                        format!(
                            "Cadence canary on {cand_rva:#x} hit {hits} time(s), but rival(s) {} also matched the cadence band.",
                            format_rvas(&tied)
                        ),
                    )
                } else {
                    (
                        ReplicationOutcome::Confirmed,
                        "passed",
                        format!(
                            "Cadence canary on {cand_rva:#x} fired {hits} time(s) in window (within {min_hits}..={}), separated from {} rival(s), and disarmed cleanly.",
                            max_hits.map_or_else(|| "inf".into(), |h| h.to_string()),
                            rivals.len()
                        ),
                    )
                }
            }
            CanaryMode::Boot => {
                let hits = rec
                    .trials
                    .first()
                    .and_then(|t| t.counts.get(&cand_rva).copied())
                    .unwrap_or(0);
                let cand_ok = hits_in_band(hits, min_hits, max_hits);
                let tied: Vec<u32> = rivals
                    .iter()
                    .copied()
                    .filter(|&r| {
                        rec.trials
                            .first()
                            .and_then(|t| t.counts.get(&r).copied())
                            .is_some_and(|h| hits_in_band(h, min_hits, max_hits))
                    })
                    .collect();
                if !cand_ok {
                    (
                        ReplicationOutcome::Failed,
                        "boot_missed",
                        format!(
                            "Boot canary on {cand_rva:#x} recorded {hits} hit(s) between Stage 0 and Stage 1 (required {min_hits}..={}).",
                            max_hits.map_or_else(|| "inf".into(), |h| h.to_string())
                        ),
                    )
                } else if !tied.is_empty() {
                    (
                        ReplicationOutcome::Inconclusive,
                        "rival_tie",
                        format!(
                            "Boot canary on {cand_rva:#x} hit {hits} time(s) during startup, but rival(s) {} also matched the boot hit band.",
                            format_rvas(&tied)
                        ),
                    )
                } else {
                    (
                        ReplicationOutcome::Confirmed,
                        "passed",
                        format!(
                            "Boot canary on {cand_rva:#x} fired {hits} time(s) between Stage 0 and Stage 1 (within {min_hits}..={}), separated from {} rival(s), and disarmed automatically at Stage 1.",
                            max_hits.map_or_else(|| "inf".into(), |h| h.to_string()),
                            rivals.len()
                        ),
                    )
                }
            }
            CanaryMode::Differential => {
                // A control the game ignored is no control, so a competing action must
                // show the screen the directions name as well.
                let screen_mismatch = rec.trials.iter().find_map(|t| {
                    let id = t.action.as_deref()?;
                    let want = match t.role {
                        "positive" => params.expect_screen?,
                        "competing" => {
                            let to = self.d.action(id)?.to.as_str();
                            (to != UNKNOWN_STATE).then_some(to)?
                        }
                        _ => return None,
                    };
                    (t.screen.as_deref() != Some(want)).then(|| {
                        (
                            t.round,
                            id.to_owned(),
                            t.screen.clone().unwrap_or_else(|| "unknown".into()),
                            want.to_owned(),
                        )
                    })
                });
                let idle_fired = rec
                    .trials
                    .iter()
                    .any(|t| t.role == "idle" && t.counts.get(&cand_rva).copied().unwrap_or(0) > 0);
                let competing_fired = rec.trials.iter().any(|t| {
                    t.role == "competing" && t.counts.get(&cand_rva).copied().unwrap_or(0) > 0
                });
                let positive_ok = rec.trials.iter().any(|t| t.role == "positive")
                    && rec.trials.iter().filter(|t| t.role == "positive").all(|t| {
                        hits_in_band(
                            t.counts.get(&cand_rva).copied().unwrap_or(0),
                            min_hits,
                            max_hits,
                        )
                    });
                let tied: Vec<u32> = rivals
                    .iter()
                    .copied()
                    .filter(|&r| clean_differential(r, &rec.trials, min_hits, max_hits))
                    .collect();
                let pos_name = params.action.unwrap_or("action");
                let rounds = rec.trials.iter().filter(|t| t.role == "positive").count();

                if let Some((round, id, got, want)) = screen_mismatch {
                    (
                        ReplicationOutcome::Failed,
                        "screen_mismatch",
                        format!(
                            "Differential canary round {round} after {id} showed screen '{got}' instead of expected '{want}'."
                        ),
                    )
                } else if idle_fired {
                    (
                        ReplicationOutcome::Failed,
                        "background_firing",
                        format!(
                            "Differential canary on {cand_rva:#x} fired during an idle negative baseline window (not specific to {pos_name})."
                        ),
                    )
                } else if competing_fired {
                    (
                        ReplicationOutcome::Failed,
                        "competing_firing",
                        format!(
                            "Differential canary on {cand_rva:#x} fired during a competing control action (shared dispatcher, not specific to {pos_name})."
                        ),
                    )
                } else if !positive_ok {
                    (
                        ReplicationOutcome::Failed,
                        "positive_missed",
                        format!(
                            "Differential canary on {cand_rva:#x} did not hit within {min_hits}..={} on every positive {pos_name} trial.",
                            max_hits.map_or_else(|| "inf".into(), |h| h.to_string())
                        ),
                    )
                } else if !tied.is_empty() {
                    (
                        ReplicationOutcome::Inconclusive,
                        "rival_tie",
                        format!(
                            "Differential canary on {cand_rva:#x} matched {pos_name} cleanly across {rounds} round(s), but rival(s) {} matched identically.",
                            format_rvas(&tied)
                        ),
                    )
                } else {
                    (
                        ReplicationOutcome::Confirmed,
                        "passed",
                        format!(
                            "Differential canary on {cand_rva:#x} fired on all {rounds} positive '{pos_name}' trial(s), 0 times on idle and {} competing trial(s), separated from {} rival(s), and disarmed cleanly.",
                            rec.trials.iter().filter(|t| t.role == "competing").count(),
                            rivals.len()
                        ),
                    )
                }
            }
        };

        let attested_by = Attestation::tool(tool_names::MCP_LIVE_CANARY, env!("CARGO_PKG_VERSION"))
            .map_err(Stop::failed)?;
        let source_ref = format!("canary:fn:0x{cand_rva:08X}");
        let hypothesis = match params.mode {
            CanaryMode::Cadence => format!(
                "Function {cand_rva:#x} executes continuously at {min_hits}..={} hits per window while idle.",
                max_hits.map_or_else(|| "inf".into(), |h| h.to_string())
            ),
            CanaryMode::Boot => format!(
                "Startup function {cand_rva:#x} executes at {min_hits}..={} hits between Stage 0 and Stage 1 (first Present).",
                max_hits.map_or_else(|| "inf".into(), |h| h.to_string())
            ),
            CanaryMode::Differential => format!(
                "Function {cand_rva:#x} executes on '{}' and never during idle baselines or competing actions.",
                params.action.unwrap_or("action")
            ),
        };
        let attempt = record_checked_replication_attempt(
            self.server.workspace.project_dir(),
            NewReplicationAttempt {
                goal_id: goal_id.to_owned(),
                strategy: ReplicationStrategy::LiveCanary,
                hypothesis,
                command: format!(
                    "run_recipe canary mode={} goal={goal_id} rva={cand_rva:#x}",
                    params.mode.as_str()
                ),
                outcome,
                summary: summary.clone(),
                evidence_refs: vec![source_ref.clone()],
                suggested_human_test: None,
                attested_by: attested_by.clone(),
            },
            cand_rva,
        )
        .map_err(|e| Stop::failed(format!("the canary replication cannot be recorded: {e}")))?;

        if outcome != ReplicationOutcome::Confirmed {
            rec.outcome = word;
            return Err(Stop::failed(format!(
                "{summary} (replication {}, attested {})",
                attempt.id,
                attempt
                    .attested_by
                    .as_ref()
                    .map_or_else(|| "none".into(), ToString::to_string)
            )));
        }

        // Attach goal-bound, build-bound LiveCanary observation and advance Lead -> ObservedLive.
        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let build = self.server.workspace.catalog_mut().build.clone();
        let goal_status = {
            let catalog = self.server.workspace.catalog_mut();
            let ev = EvidenceItem {
                id: format!("canary:{goal_id}:0x{cand_rva:X}"),
                kind: EvidenceKind::LiveCanary,
                stance: EvidenceStance::Supporting,
                summary: summary.clone(),
                source_ref,
                build,
                project_revision: None,
                target_value: Some(cand_rva),
                stale: false,
                attested_by: Some(attested_by),
            };
            let updated = catalog
                .record_live_observation(goal_id, None, ev)
                .map_err(|e| Stop::failed(format!("cannot attach LiveCanary evidence: {e}")))?;
            updated.status.as_str().to_owned()
        };
        self.server
            .workspace
            .save_goals()
            .map_err(|e| Stop::failed(format!("cannot save goals.json: {e}")))?;

        Ok(json!({
            "passed": true,
            "mode": params.mode.as_str(),
            "candidate_rva": format!("{cand_rva:#x}"),
            "rivals": rivals.iter().map(|r| format!("{r:#x}")).collect::<Vec<_>>(),
            "disarmed": true,
            "goal_status": goal_status,
            "trials": rec.trials.iter().map(Trial::json).collect::<Vec<_>>(),
            "replication": attempt.id,
            "attested_by": attempt.attested_by.map(|a| a.to_string()),
        }))
    }

    fn link_boot_canary_counts(&mut self) -> Result<BTreeMap<u32, u64>, String> {
        let session = self.server.live_session.as_mut().ok_or("no live session")?;
        let reply = session.ask(&json!({ "cmd": "status" }))?;
        let rows = reply
            .get("boot_canary_counts")
            .and_then(Value::as_array)
            .ok_or("status returned no boot_canary_counts array")?;
        let mut out = BTreeMap::new();
        for row in rows {
            let rva = row
                .get("rva")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or("boot_canary_counts row missing u32 rva")?;
            let hits = row
                .get("hits")
                .and_then(Value::as_u64)
                .ok_or("boot_canary_counts row missing u64 hits")?;
            out.insert(rva, hits);
        }
        Ok(out)
    }

    fn link_canary_arm(&mut self, rvas: &[u32]) -> Result<(), String> {
        let session = self.server.live_session.as_mut().ok_or("no live session")?;
        let reply = session.ask(&json!({ "cmd": "canary_arm", "rvas": rvas }))?;
        if reply.get("armed").and_then(Value::as_u64) != Some(rvas.len() as u64) {
            return Err("the game did not confirm arming all requested canaries".into());
        }
        Ok(())
    }

    fn link_canary_read(&mut self, reset: bool) -> Result<BTreeMap<u32, u64>, String> {
        let session = self.server.live_session.as_mut().ok_or("no live session")?;
        let reply = session.ask(&json!({ "cmd": "canary_read", "reset": reset }))?;
        let rows = reply
            .get("counts")
            .and_then(Value::as_array)
            .ok_or("canary_read returned no counts array")?;
        let mut out = BTreeMap::new();
        for row in rows {
            let rva = row
                .get("rva")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or("canary_read row missing u32 rva")?;
            let hits = row
                .get("hits")
                .and_then(Value::as_u64)
                .ok_or("canary_read row missing u64 hits")?;
            out.insert(rva, hits);
        }
        Ok(out)
    }

    /// Always runs through the game's own link, never the checked path.
    pub(super) fn disarm_canaries(&mut self) -> Result<(), String> {
        let mut last = String::from("no try");
        for i in 0..DISARM_TRIES {
            if i > 0 {
                self.sleep(DISARM_RETRY_WAIT);
            }
            let Some(session) = self.server.live_session.as_mut() else {
                return Err("no live session".into());
            };
            match session.ask(&json!({ "cmd": "canary_disarm" })) {
                Ok(reply) if reply.get("armed").and_then(Value::as_u64) == Some(0) => {
                    return Ok(());
                }
                Ok(_) => last = "the game did not confirm armed == 0".into(),
                Err(e) => last = format!("canary_disarm was refused: {e}"),
            }
        }
        Err(last)
    }

    pub(super) fn canary_disarm_failed(&mut self, goal: &str) -> Stop {
        let mut errors = Vec::new();
        let note = "a canary check could not disarm its function-entry stubs: the game process may still have temporary detours installed";
        if let Some(mode) = self.server.autopilot.as_mut() {
            mode.latch_stop(note);
            if let Err(e) = mode.live_parts().0.dir.set_flag(Flag::Stop, note) {
                errors.push(format!("stop flag: {e}"));
            }
            for (step, status) in [
                (CANARY_DISARM_FAILED_LINE, Status::Failed),
                (HAZARD_STEP, Status::Done),
            ] {
                if let Err(e) = mode.journal().append(
                    NewEntry::new(LIVE_STAGE, step, status)
                        .tool("run_recipe")
                        .goal(Some(goal))
                        .note(note),
                ) {
                    errors.push(format!("{step} journal: {e}"));
                }
            }
        }
        if let Err(e) = self.end_existing(end_reason::CANARY_DISARM_FAILED, note) {
            errors.push(format!("session cleanup: {e}"));
        }
        self.server.screen.deferred.clear();
        let mut why = DISARM_FAILED_TEXT.to_owned();
        for e in errors {
            why.push_str("; ");
            why.push_str(&e);
        }
        Stop::failed(why)
    }

    fn canary_guard_stop(&mut self) -> Stop {
        let mut why =
            "the user-input guard latched or could not be verified; all canaries were disarmed first"
                .to_owned();
        if let Some(mode) = self.server.autopilot.as_mut() {
            let check = crate::live_driver::with_driver(
                mode,
                self.server.live_session.as_mut(),
                |ctx, driver, link| driver.check_input_guard(ctx, link),
            );
            if let Err(e) = check {
                why.push_str(&format!("; guard cleanup: {e}"));
            }
            let dir = mode.live_parts().0.dir;
            if !dir.flags().pause {
                if let Err(e) = dir.set_flag(Flag::Pause, "canary input guard unavailable") {
                    mode.latch_stop("input guard pause could not be saved");
                    why.push_str(&format!("; pause failed: {e}"));
                }
            }
        }
        if let Err(e) = self.end_existing(end_reason::INPUT_GUARD_UNAVAILABLE, "canary input guard")
        {
            why.push_str(&format!("; session cleanup: {e}"));
        }
        Stop::failed(why)
    }
}

fn format_rvas(rvas: &[u32]) -> String {
    rvas.iter()
        .map(|r| format!("{r:#x}"))
        .collect::<Vec<_>>()
        .join(", ")
}
