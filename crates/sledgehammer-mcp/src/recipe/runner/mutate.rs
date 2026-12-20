//! The `mutate` step (AP-16): the mutation check.
//!
//! The address holds what the screen shows, or the check says so: read the value at the
//! address (the recorder's `read`) and on screen (an agreed `read_screen`), write a test
//! value, wait until the screen shows it, put the original back, read it back and see the
//! screen show it again. The tool records the outcome as a `live_mutation` replication.
//! The judge treats the log as an assertion, even with a tool attestation.
//!
//! **Restored every time.** From the moment the test value may be in the game, every way
//! out of the step restores first, through the game's own link and not through the
//! checked path (which refuses once the run is paused or stopped, a hazard latched or the
//! input guard fired, and would end the session the restore needs):
//!
//! * the screen disagrees, or never shows the test value within [`POLLS`] reads;
//! * a read of the screen fails, or the run is paused or stopped (the checked call is
//!   refused);
//! * a hazard shows (the read reports it without ending the session; the session ends
//!   through the hazard path once the value is back, see
//!   [`GoalsServer::settle_deferred_hazard`]);
//! * the user-input guard latched (looked at on the link before every read; the guard's
//!   own path, `live_session_status`, ends the session and pauses the run once the value
//!   is back);
//! * the write itself failed (it may have changed something).
//!
//! A restore that fails (the game is gone, the write is refused, the value read back is
//! not the original) journals `restore_failed` and a `hazard` line (so the run stops),
//! ends the session, and the answer says the value may be left changed and how to restore
//! the save backup.
//!
//! The journal holds digests and an outcome word, never a value or an address. The values
//! and the address go to the private result file, in `addresses`.

use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{hash_value, NewEntry, Status, HAZARD_STEP};
use sledgehammer_autopilot::live_session::end_reason;
use sledgehammer_autopilot::recipe::{
    parse_addr, Expr, ScanType, Step, MUTATION_CHECK_LINE, RESTORE_FAILED_LINE,
};
use sledgehammer_autopilot::screen::LIVE_STAGE;
use sledgehammer_discover::approvals::{
    record_replication_attempt, NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};

use super::{Runner, Stop};

/// Reads of the screen, a second apart, a check waits for the test value to show (and
/// for the original to show again).
const POLLS: u32 = 5;
const POLL: Duration = Duration::from_secs(1);
/// Writes of the original a restore tries before it gives up.
const RESTORE_TRIES: u32 = 3;
/// How far from the original a default test value is: visible in the units digit.
const STEP: f64 = 7.0;
/// The most most integers can hold exactly in the numbers the link carries.
const EXACT: f64 = 9_007_199_254_740_991.0;

/// What a restore failure says to the model and the owner.
const RESTORE_FAILED_TEXT: &str = "the original value could not be put back, so the test value may be left in the game. If the game saved while it was set, that save keeps it: restore the run's save backup with sledgehammer-autopilot saves restore --backup <id> (saves list shows the backups). The live session was ended and the run stops";

/// The type's range as a pair of numbers.
fn range(ty: ScanType) -> (f64, f64) {
    match ty {
        ScanType::U8 => (0.0, f64::from(u8::MAX)),
        ScanType::I16 => (f64::from(i16::MIN), f64::from(i16::MAX)),
        ScanType::I32 => (f64::from(i32::MIN), f64::from(i32::MAX)),
        ScanType::I64 => (-EXACT, EXACT),
        ScanType::F32 => (f64::from(f32::MIN), f64::from(f32::MAX)),
        ScanType::F64 => (f64::MIN, f64::MAX),
    }
}

/// `v` as the type stores it.
#[allow(clippy::cast_possible_truncation)]
fn stored(ty: ScanType, v: f64) -> f64 {
    match ty {
        ScanType::F32 => f64::from(v as f32),
        _ => v,
    }
}

/// Whether two numbers read from the game are the same value (bit for bit; the game's
/// numbers are never NaN here).
fn same(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits() || a == b
}

/// The test value when the recipe names none: the original plus a small step, or minus it
/// at the top of the type's range.
fn default_test(original: f64, ty: ScanType) -> Result<f64, String> {
    let (_, hi) = range(ty);
    let up = original + STEP;
    let test = if up <= hi { up } else { original - STEP };
    check_test(test, original, ty)?;
    Ok(test)
}

/// Whether `test` is a value to write: finite, inside the type's range, a whole number for
/// an integer type, and not the original (a screen could not tell it from the original).
fn check_test(test: f64, original: f64, ty: ScanType) -> Result<(), String> {
    let (lo, hi) = range(ty);
    if !test.is_finite() || test < lo || test > hi {
        return Err(format!(
            "the test value is not in the range of {}",
            ty.as_str()
        ));
    }
    if !ty.is_float() && test.fract() != 0.0 {
        return Err(format!(
            "the test value is not a whole number, and {} holds whole numbers",
            ty.as_str()
        ));
    }
    if same(stored(ty, test), original) {
        return Err(
            "the test value equals the original: the screen could not tell them apart".into(),
        );
    }
    Ok(())
}

/// Why a step that wrote the test value does not pass.
enum Way {
    /// A hazard on screen (deferred: the session is still up).
    Hazard,
    /// The user-input guard latched.
    Guard,
    /// A call was refused (the run is paused or stopped, a gate) or failed.
    Stop(Stop),
    /// The screen never showed the number.
    Never(String),
}

/// What the check keeps for the private result file.
#[derive(Default)]
struct Record {
    addr: Option<u64>,
    ty: Option<ScanType>,
    original: Option<f64>,
    screen_before: Option<f64>,
    test: Option<f64>,
    written: bool,
    restored: Option<bool>,
    restore_error: Option<String>,
    outcome: &'static str,
}

impl Record {
    fn json(&self, pass: u32, path: &str) -> Value {
        json!({
            "pass": pass,
            "step": path,
            "mutation": {
                "addr": self.addr.map(|a| format!("{a:#x}")),
                "type": self.ty.map(ScanType::as_str),
                "original": self.original,
                "screen_before": self.screen_before,
                "test": self.test,
                "written": self.written,
                "restored": self.restored,
                "restore_error": self.restore_error,
                "outcome": self.outcome,
            },
        })
    }
}

/// The address and type a check works on.
#[derive(Clone, Copy)]
struct Target {
    addr: u64,
    ty: ScanType,
}

impl Runner<'_> {
    /// The mutation check. `step` is the recipe's own step (its digest goes to the
    /// journal); the answer says what happened in words, and the numbers and the address
    /// go to the result file.
    pub(super) fn mutate(
        &mut self,
        path: &str,
        step: &Step,
        addr: Option<&str>,
        test: Option<&Expr>,
        ty: Option<ScanType>,
    ) -> Result<Value, Stop> {
        let goal = self.recipe.goal.clone();
        let started = {
            let Some(mode) = self.server.autopilot.as_ref() else {
                return Err(Stop::failed(
                    "a mutation check runs only in an Autopilot run",
                ));
            };
            mode.journal()
                .append(
                    NewEntry::new(LIVE_STAGE, MUTATION_CHECK_LINE, Status::Started)
                        .tool("run_recipe")
                        .goal(Some(&goal))
                        .inputs(hash_value(&json!(step))),
                )
                .map_err(|e| {
                    Stop::failed(format!(
                        "the run journal cannot be written ({e}), so the check did not start"
                    ))
                })?
        };
        let mut rec = Record::default();
        let result = self.mutate_checked(&goal, addr, test, ty, &mut rec);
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
        let record = rec.json(self.pass, path);
        self.addresses.push(record);
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::ending(&started, status)
                    .outputs(hash_value(
                        &json!({ "outcome": word, "restored": rec.restored }),
                    ))
                    .note(word),
            );
        }
        result
    }

    /// The check proper; `rec` says what happened whichever way it ends.
    fn mutate_checked(
        &mut self,
        goal: &str,
        addr: Option<&str>,
        test: Option<&Expr>,
        ty: Option<ScanType>,
        rec: &mut Record,
    ) -> Result<Value, Stop> {
        let hunted = self.hunted.clone().ok_or_else(|| {
            Stop::failed("no value was read yet: a read_screen step comes before mutate")
        })?;
        let ty = ty.or(self.ty).ok_or_else(|| {
            Stop::failed("the check needs the type the address holds: name type, or scan first")
        })?;
        rec.ty = Some(ty);
        let target = Target {
            addr: self.mutation_address(addr)?,
            ty,
        };
        rec.addr = Some(target.addr);

        // Before any write: the game and the screen agree on what the value is.
        let original = self.link_read(target).map_err(|e| {
            rec.outcome = "read_failed";
            Stop::failed(format!(
                "the value cannot be read, so nothing was written: {e}"
            ))
        })?;
        rec.original = Some(original);
        if !original.is_finite() {
            rec.outcome = "read_failed";
            return Err(Stop::failed(
                "the address holds no finite number, so nothing was written",
            ));
        }
        self.fresh = None;
        let screen = self.read_value(&hunted)?;
        rec.screen_before = Some(screen);
        if (screen - original).abs() > ty.screen_tolerance() {
            rec.outcome = "disagreed";
            return Err(Stop::failed(
                "the address does not hold the number the screen shows, so nothing was written: it is not the value, or the screen reads wrong",
            ));
        }
        let test = match test {
            Some(e) => self.eval(e)?,
            None => default_test(original, ty).map_err(Stop::failed)?,
        };
        check_test(test, original, ty).map_err(|why| {
            rec.outcome = "bad_test_value";
            Stop::failed(format!("{why}; nothing was written"))
        })?;
        rec.test = Some(test);

        // The test value may be in the game from here on.
        self.server.screen.deferred.clear();
        self.server.screen.defer_hazard = true;
        self.server.screen.write_open = true;
        let written = self.call(
            "live_write",
            &json!({ "addr": format!("{:#x}", target.addr), "type": ty.as_str(), "value": test }),
        );
        self.server.screen.write_open = false;
        if let Err(stop) = &written {
            if stop.refused {
                // Refused before it ran (a rule, the halt, the gate): nothing was written.
                self.server.screen.defer_hazard = false;
                return written;
            }
        }
        rec.written = true;
        self.fresh = None;
        let seen = match written {
            Ok(_) => self.await_screen(&hunted, test, ty),
            Err(stop) => Err(Way::Stop(stop)),
        };

        // Restore first, whatever came of the wait.
        let restored = self.restore(target, original);
        let after = match (&restored, &seen) {
            (Ok(()), Ok(())) => Some(self.await_screen(&hunted, original, ty)),
            _ => None,
        };
        self.server.screen.defer_hazard = false;
        self.fresh = None;
        match &restored {
            Ok(()) => rec.restored = Some(true),
            Err(e) => {
                rec.restored = Some(false);
                rec.restore_error = Some(e.clone());
                rec.outcome = "restore_failed";
                // A hazard seen meanwhile still ends the session through its own path.
                let _ = self.server.settle_deferred_hazard();
                return Err(self.restore_failed(goal));
            }
        }

        // The value is back: now the paths that end the session may run.
        let hazard = self.server.settle_deferred_hazard();
        let latched = self.guard_latched();
        let way = match (seen, after) {
            (Err(way), _) => Some(way),
            (Ok(()), Some(Err(way))) => Some(way),
            (Ok(()), _) => None,
        };
        if latched || matches!(way, Some(Way::Guard)) {
            // The driver's own path ends the session and pauses the run.
            let _ = self.call("live_session_status", &json!({}));
            rec.outcome = "input_guard";
            return Err(Stop::failed(
                "the user-input guard latched during the check: the original value was restored first, the live session was ended and the run is paused",
            ));
        }
        if hazard.is_some() || matches!(way, Some(Way::Hazard)) {
            rec.outcome = "hazard";
            return Err(Stop::failed(
                "a hazard appeared on screen during the check: the original value was restored first, then the live session was ended and the run stops",
            ));
        }
        match way {
            None => {}
            Some(Way::Stop(stop)) => {
                rec.outcome = if stop.refused { "refused" } else { "failed" };
                return Err(Stop {
                    why: format!("{}; the original value was restored first", stop.why),
                    ..stop
                });
            }
            Some(Way::Never(why)) => {
                rec.outcome = "never_showed";
                return Err(Stop::failed(format!(
                    "the screen did not show the number the check needed within {POLLS} reads ({why}); the original value was restored"
                )));
            }
            Some(Way::Hazard | Way::Guard) => {}
        }
        self.record_pass(goal)
    }

    /// The address a check writes to: the one the scan holds, or the one the recipe names
    /// when this game process's scan or watch found it. Nothing else, and no write has
    /// happened when this refuses.
    fn mutation_address(&mut self, named: Option<&str>) -> Result<u64, Stop> {
        let listed = self.call("live_candidates", &json!({ "limit": 200 }));
        let (items, total) = match listed {
            Ok(r) => {
                let items: Vec<u64> = r
                    .get("items")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|i| i.get("addr").and_then(Value::as_str))
                    .filter_map(parse_addr)
                    .collect();
                (items, r.get("total").and_then(Value::as_u64).unwrap_or(0))
            }
            // A game process with no scan: a named address may still be one a watch found.
            Err(_) if named.is_some() => (Vec::new(), 0),
            Err(e) => return Err(e),
        };
        self.found.extend(items.iter().copied());
        match named {
            Some(text) => {
                let addr = parse_addr(text)
                    .ok_or_else(|| Stop::failed("addr must be a hex address like 0x2000001130"))?;
                if self.found.contains(&addr) {
                    Ok(addr)
                } else {
                    Err(Stop::refused(
                        "addr is not an address this game process's scan or watch found: a check writes only to an address the session found, so nothing was written",
                    ))
                }
            }
            None => match items.as_slice() {
                [one] if total == 1 => Ok(*one),
                _ => Err(Stop::failed(format!(
                    "the scan holds {total} addresses, and the check needs exactly one: narrow the scan, or name addr"
                ))),
            },
        }
    }

    /// Reads the screen until it shows `want` for the hunted value, up to [`POLLS`] times.
    /// A hazard is deferred (the session stays up), and a latched guard is seen on the
    /// link before each read, so the caller can restore first.
    fn await_screen(&mut self, value: &str, want: f64, ty: ScanType) -> Result<(), Way> {
        let mut why = String::from("no read");
        for i in 0..POLLS {
            if i > 0 {
                self.sleep(POLL);
            }
            if self.guard_latched() {
                return Err(Way::Guard);
            }
            match self.read(0, &[value.to_owned()]) {
                Ok(read) => {
                    if !self.server.screen.deferred.is_empty() {
                        return Err(Way::Hazard);
                    }
                    if read.agreed {
                        match read.values.get(value) {
                            Some(n) if (n - want).abs() <= ty.screen_tolerance() => return Ok(()),
                            Some(_) => why = "it showed another number".into(),
                            None => why = "it showed no number".into(),
                        }
                    } else {
                        why = format!("the reads did not agree: {}", read.why);
                    }
                }
                Err(stop) => {
                    if !self.server.screen.deferred.is_empty() {
                        return Err(Way::Hazard);
                    }
                    return Err(Way::Stop(stop));
                }
            }
        }
        Err(Way::Never(why))
    }

    /// The original back, verified by reading it: nothing to do when it is back already.
    /// Goes through the game's own link, never the checked path.
    fn restore(&mut self, t: Target, original: f64) -> Result<(), String> {
        if self.link_read(t).is_ok_and(|v| same(v, original)) {
            return Ok(());
        }
        let mut last = String::from("no try");
        for i in 0..RESTORE_TRIES {
            if i > 0 {
                self.sleep(POLL);
            }
            match self.link_write(t, original) {
                Ok(()) => match self.link_read(t) {
                    Ok(v) if same(v, original) => return Ok(()),
                    Ok(_) => last = "the value read back is not the original".into(),
                    Err(e) => last = format!("the restored value cannot be read back: {e}"),
                },
                Err(e) => last = format!("the write was refused: {e}"),
            }
        }
        Err(last)
    }

    /// A restore failed: the `restore_failed` line, a `hazard` line (the stop rules end
    /// the run on it), the session ended. The stop says what may be left in the game.
    fn restore_failed(&mut self, goal: &str) -> Stop {
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::new(LIVE_STAGE, RESTORE_FAILED_LINE, Status::Failed)
                    .tool("run_recipe")
                    .goal(Some(goal))
                    .note("the test value may be left in the game"),
            );
            let _ = mode.journal().append(
                NewEntry::new(LIVE_STAGE, HAZARD_STEP, Status::Done)
                    .tool("run_recipe")
                    .goal(Some(goal))
                    .note("a mutation check could not restore the original value: the test value may be left in the game"),
            );
        }
        let _ = self.server.end_live_session(
            end_reason::RESTORE_FAILED,
            "a mutation check could not restore the original value",
        );
        Stop::failed(RESTORE_FAILED_TEXT)
    }

    /// The pass: a confirmed replication attested to the tool.
    fn record_pass(&mut self, goal: &str) -> Result<Value, Stop> {
        let attested_by =
            Attestation::tool(tool_names::MCP_LIVE_MUTATION, env!("CARGO_PKG_VERSION"))
                .map_err(Stop::failed)?;
        let attempt = record_replication_attempt(
            self.server.workspace.project_dir(),
            NewReplicationAttempt {
                goal_id: goal.to_owned(),
                strategy: ReplicationStrategy::LiveMutation,
                hypothesis: "The address the scan found holds the value the screen shows: a test value written there shows on screen, and the original comes back."
                    .to_owned(),
                command: format!("run_recipe mutate goal={goal}"),
                outcome: ReplicationOutcome::Confirmed,
                summary: "A test value written to the address was shown on screen, the original value was written back and read back, and the screen showed it again."
                    .to_owned(),
                evidence_refs: Vec::new(),
                suggested_human_test: None,
                attested_by,
            },
        )
        .map_err(|e| Stop::failed(format!("the mutation check cannot be recorded: {e}")))?;
        Ok(json!({
            "passed": true,
            "screen_showed_test_value": true,
            "restored": true,
            "replication": attempt.id,
            "attested_by": attempt.attested_by.map(|a| a.to_string()),
        }))
    }

    /// The value at the address, from the game, through its own link.
    fn link_read(&mut self, t: Target) -> Result<f64, String> {
        let session = self.server.live_session.as_mut().ok_or("no live session")?;
        let r = session.ask(&json!({ "cmd": "read", "addr": t.addr, "ty": t.ty.as_str() }))?;
        r.get("value")
            .and_then(Value::as_f64)
            .ok_or_else(|| "the game gave no value".to_owned())
    }

    /// Writes a value, through the game's own link.
    fn link_write(&mut self, t: Target, value: f64) -> Result<(), String> {
        let session = self.server.live_session.as_mut().ok_or("no live session")?;
        session
            .ask(&json!({ "cmd": "write", "addr": t.addr, "ty": t.ty.as_str(), "value": value }))
            .map(|_| ())
    }

    /// Whether the user-input guard has latched, asked of the game directly (the checked
    /// path would end the session before the value is back).
    fn guard_latched(&mut self) -> bool {
        self.server
            .live_session
            .as_mut()
            .and_then(|s| s.link_request(&json!({ "cmd": "status" })).ok())
            .and_then(|st| {
                st.pointer("/session/input_guard/latched")
                    .and_then(Value::as_bool)
            })
            == Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_test_value_is_a_small_visible_step_inside_the_range() {
        assert_eq!(default_test(1234.0, ScanType::I32).unwrap(), 1241.0);
        assert_eq!(default_test(250.0, ScanType::U8).unwrap(), 243.0);
        assert_eq!(
            default_test(2_147_483_647.0, ScanType::I32).unwrap(),
            2_147_483_640.0
        );
        assert_eq!(default_test(32_767.0, ScanType::I16).unwrap(), 32_760.0);
        assert_eq!(default_test(12.5, ScanType::F32).unwrap(), 19.5);
        // A float too large for a step to change has no test value.
        assert!(default_test(f64::from(f32::MAX), ScanType::F32).is_err());
        assert!(default_test(f64::MAX, ScanType::F64).is_err());
    }

    #[test]
    fn a_named_test_value_is_checked_against_the_type_and_the_original() {
        assert!(check_test(99.0, 1234.0, ScanType::I32).is_ok());
        assert!(check_test(1234.0, 1234.0, ScanType::I32).is_err());
        assert!(check_test(300.0, 5.0, ScanType::U8).is_err());
        assert!(check_test(-1.0, 5.0, ScanType::U8).is_err());
        assert!(check_test(1.5, 5.0, ScanType::I32).is_err());
        assert!(check_test(1.5, 5.0, ScanType::F32).is_ok());
        assert!(check_test(f64::NAN, 5.0, ScanType::F32).is_err());
        // An f32 cannot tell these apart, so the screen could not either.
        assert!(check_test(16_777_217.0, 16_777_216.0, ScanType::F32).is_err());
    }

    #[test]
    fn the_same_value_is_compared_bit_for_bit() {
        assert!(same(1.5, 1.5));
        assert!(!same(1.5, 1.5000001));
        assert!(same(0.0, -0.0));
    }
}
