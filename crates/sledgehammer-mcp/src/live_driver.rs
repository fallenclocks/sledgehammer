//! The live session tools of autopilot mode: `live_session_start`, `live_session_status`
//! and `live_session_end`, over the Autopilot session driver
//! ([`sledgehammer_autopilot::live_session`]).
//!
//! They are offered only in an Autopilot run whose fence allows live play and whose
//! server has its live tools open (`--live`, which the harness passes then). Like every
//! tool in autopilot mode they are journaled (digests only) and fenced; a refusal of the
//! driver (the fence's verdict, consent, the preflight) is journaled `refused`.
//!
//! In autopilot mode every other live tool (`live_*`, `session_*`) refuses until a session
//! started here is up. `live_end` and `session_end` still end the game's session the way
//! they always do, and the driver then finishes the session record.
//!
//! `live_session_start` blocks while it waits for the owner's answer (`[live]
//! ask_wait_seconds`) and for the game's live link (`[live] boot_seconds`). Claude Code's
//! MCP tool timeout is far longer unless `MCP_TOOL_TIMEOUT` sets it shorter.

use serde_json::{json, Value};
use sledgehammer_autopilot::launch::SessionKind;
use sledgehammer_autopilot::live_session::{
    end_reason, ForeignInput, GameLink, LiveDriver, LiveError, LiveWorld, NoLink,
};

use crate::autopilot::AutopilotMode;
use crate::goals_server::GoalsServer;
use crate::Session;

/// The live session tools.
pub const LIVE_SESSION_TOOL_NAMES: &[&str] = &[
    "live_session_start",
    "live_session_status",
    "live_session_end",
];

/// Longest reason, in characters (the consent request keeps 300 of them).
const MAX_REASON: usize = 600;

/// Whether `name` is one of the live session tools.
pub(crate) fn is_session_tool(name: &str) -> bool {
    LIVE_SESSION_TOOL_NAMES.contains(&name)
}

/// The tool definitions.
pub(crate) fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "live_session_start",
            "description": "Start a live session of the game through the Autopilot session driver: the fence's live verdict, the owner's consent (with consent ask the owner is asked and may say no; the call waits for the answer), the preflight (the install check again, online flags, no other copy of the game running), a backup of the save folders, then the launch through the self-test (trace: an AI session with the sampler; watch: watchpoints only; harvest: one harvest pass, no live link) or attach (no launch: the owner's running copy, always asked), and the wait for the game's live link. Blocks until the game answers or the start is refused. Keep the launch conditions it returns (Story Mode only where listed). Every other live tool refuses until a session is up.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["trace", "watch", "harvest", "attach"] },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_REASON,
                        "description": "Why the run needs the game now, in a sentence or two. The owner reads it in the consent request (paths and user names masked, at most 300 characters)."
                    },
                    "boot_canaries": {
                        "type": "array",
                        "maxItems": 4,
                        "items": { "type": "string" },
                        "description": "Optional up to 4 executable function RVAs (hex like \"0x30BE20\") to arm as passive execution canaries at Stage 0 (before game init completes) and automatically disarm at Stage 1 (first Present) for verifying startup registrars."
                    }
                },
                "required": ["kind", "reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }),
        json!({
            "name": "live_session_status",
            "description": "Whether a live session is up: its kind, whether the live link answered, minutes up and left, the consent it started with, its save backup and launch conditions; or how the last one ended (a crash, the time limit, the end you asked for). A game that exited on its own is noticed here and journaled as a crash. Read-only apart from that.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "openWorldHint": true }
        }),
        json!({
            "name": "live_session_end",
            "description": "End the live session that is up: the game's live link gets end (the recorder writes its last window and the self-test closes the game), the driver waits for the launcher to exit, ends what is left of it, and records the end. Cannot be undone.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": { "type": "string", "minLength": 1, "maxLength": MAX_REASON }
                },
                "required": ["reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
        }),
    ]
}

/// The server's own live link, as the driver uses it. `end` goes through `live_end`, so
/// the trace of an AI session is loaded for the `trace_*` tools as it always is; a game
/// that is not in an AI session gets a plain `end`.
struct SessionLink<'a>(&'a mut Session);

impl GameLink for SessionLink<'_> {
    fn request(&mut self, req: &Value) -> Result<Value, String> {
        self.0.link_request(req)
    }

    fn end(&mut self, verified_status: &Value) -> Result<Value, String> {
        self.0.end_verified(verified_status)
    }
}

/// Runs `f` with the run's context, its driver and a link to the game (none without a
/// live session).
pub(crate) fn with_driver<T>(
    mode: &mut AutopilotMode,
    session: Option<&mut Session>,
    f: impl FnOnce(
        &sledgehammer_autopilot::live_session::RunContext<'_>,
        &mut LiveDriver,
        &mut dyn GameLink,
    ) -> T,
) -> T {
    let (ctx, driver) = mode.live_parts();
    match session {
        Some(s) => {
            s.live.guarded_only = true;
            s.live.verified_end = None;
            f(&ctx, driver, &mut SessionLink(s))
        }
        None => f(&ctx, driver, &mut NoLink),
    }
}

fn reason_arg(args: &Value) -> Result<String, LiveError> {
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| LiveError::Failed("reason (non-empty string) is required".into()))?;
    if reason.chars().count() > MAX_REASON {
        return Err(LiveError::Failed(format!(
            "reason is longer than {MAX_REASON} characters"
        )));
    }
    Ok(reason.to_owned())
}

fn parse_boot_canaries(
    args: &Value,
    kind: SessionKind,
    mode: &AutopilotMode,
) -> Result<Vec<u32>, LiveError> {
    let Some(raw) = args.get("boot_canaries") else {
        return Ok(Vec::new());
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| LiveError::Failed("boot_canaries must be an array of hex RVAs".into()))?;
    if arr.is_empty() {
        return Ok(Vec::new());
    }
    if !matches!(kind, SessionKind::Trace | SessionKind::Watch) {
        return Err(LiveError::Failed(
            "boot_canaries applies only to trace or watch launches".into(),
        ));
    }
    if arr.len() > 4 {
        return Err(LiveError::Failed(
            "boot_canaries holds at most 4 function RVAs".into(),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let rva = sledgehammer_discover::goals_ops::parse_rva_value(item)
            .filter(|&v| v != 0)
            .ok_or_else(|| {
                LiveError::Failed(format!(
                    "boot_canaries entry {item} must be a non-zero RVA like \"0x30BE20\""
                ))
            })?;
        if out.contains(&rva) {
            return Err(LiveError::Failed(format!(
                "duplicate boot_canaries RVA {rva:#x}"
            )));
        }
        for range in mode.fence().opaque_ranges() {
            if range.start <= rva && rva < range.end {
                return Err(LiveError::Refused(format!(
                    "boot_canaries RVA {rva:#x} lies inside an opaque code range ({:#x}..{:#x})",
                    range.start, range.end
                )));
            }
        }
        out.push(rva);
    }
    Ok(out)
}

fn check_keys(args: &Value, allowed: &[&str], tool: &str) -> Result<(), LiveError> {
    let map = args
        .as_object()
        .ok_or_else(|| LiveError::Failed("arguments must be an object".into()))?;
    if let Some(key) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(LiveError::Failed(format!(
            "unknown argument '{key}'; {tool} takes {}",
            if allowed.is_empty() {
                "none".to_owned()
            } else {
                allowed.join(", ")
            }
        )));
    }
    Ok(())
}

/// What a latched user-input guard did, for the model: the session is over and the run is
/// paused, and the trial in progress (a directed session's, or a `live_play` script) is
/// void.
fn foreign_input_text(trip: &ForeignInput, voided: Option<String>) -> String {
    let void = match (voided, trip.playing) {
        (Some(line), _) => format!(" {line}."),
        (None, true) => {
            " The live_play script that was running is void: do not use its trace or its result."
                .to_owned()
        }
        (None, false) => String::new(),
    };
    format!(
        "foreign input: the owner touched the controls ({} input that Autopilot did not send). The live session was ended and the run is paused.{void} End your session now; the owner resumes the run with sledgehammer-autopilot run or Desktop's Resume",
        trip.kind
    )
}

/// Asks the game whether the user-input guard latched ([`LiveDriver::check_input_guard`]).
/// When it did: the trial in progress is voided, and the text for the model comes back.
fn guard_text(
    mode: &mut AutopilotMode,
    mut session: Option<&mut Session>,
) -> Result<Option<(ForeignInput, String)>, LiveError> {
    let trip = with_driver(mode, session.as_deref_mut(), |ctx, driver, link| {
        driver.check_input_guard(ctx, link)
    })?;
    Ok(trip.map(|trip| {
        let voided = session.and_then(Session::directed_void_foreign_input);
        let text = foreign_input_text(&trip, voided);
        (trip, text)
    }))
}

/// One live session tool call. `offered` is whether this server offers them.
pub(crate) fn call(
    mode: &mut AutopilotMode,
    mut session: Option<&mut Session>,
    name: &str,
    args: &Value,
    offered: bool,
) -> Result<Value, LiveError> {
    if !offered {
        return Err(LiveError::Refused(
            "live sessions are not offered in this run: the fence's live verdict refuses live play, or the server runs without its live tools".into(),
        ));
    }
    match name {
        "live_session_start" => {
            check_keys(args, &["kind", "reason", "boot_canaries"], name)?;
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| LiveError::Failed("kind is required".into()))
                .and_then(|k| SessionKind::parse(k).map_err(LiveError::Failed))?;
            let reason = reason_arg(args)?;
            let boot_canaries = parse_boot_canaries(args, kind, mode)?;
            let mut session = session;
            let up = with_driver(mode, session.as_deref_mut(), |ctx, driver, link| {
                driver.start_with_boot_canaries(ctx, kind, &reason, &boot_canaries, link)
            })?;
            // A new game process: a directed session that ended with the last one starts
            // over (a fresh session of a recipe's confirmation, or the model's own).
            if let Some(s) = session {
                s.directed_new_game();
            }
            Ok(up)
        }
        "live_session_status" => {
            check_keys(args, &[], name)?;
            if let Some((trip, text)) = guard_text(mode, session.as_deref_mut())? {
                return Ok(json!({
                    "up": false,
                    "end_reason": end_reason::FOREIGN_INPUT,
                    "foreign_input": { "kind": trip.kind, "first_ms": trip.first_ms, "events": trip.foreign_events },
                    "ended": trip.ended,
                    "next": text,
                }));
            }
            with_driver(mode, session, |ctx, driver, link| driver.status(ctx, link))
        }
        "live_session_end" => {
            check_keys(args, &["reason"], name)?;
            let reason = reason_arg(args)?;
            with_driver(mode, session, |ctx, driver, link| {
                driver.end(ctx, link, end_reason::ENDED, &reason)
            })
        }
        other => Err(LiveError::Failed(format!(
            "unknown live session tool {other}"
        ))),
    }
}

/// In autopilot mode, the refusal of a live tool other than the live session tools while
/// no session started through `live_session_start` is up. A game that exited on its own
/// is noticed here.
pub(crate) fn gate(
    mode: &mut AutopilotMode,
    mut session: Option<&mut Session>,
    name: &str,
) -> Option<String> {
    // The harvest starts its own session, so it needs none up (it refuses when one is).
    if is_session_tool(name) || name == sledgehammer_autopilot::harvest::HARVEST_TOOL {
        return None;
    }
    let up = with_driver(mode, session.as_deref_mut(), |ctx, driver, link| {
        driver.poll(ctx, link)
    });
    match up {
        Ok(true) => {}
        Ok(false) => {
            return Some(format!(
                "{name} needs a live session: none is up. Start one with live_session_start (the owner's consent and the preflight come first)"
            ))
        }
        Err(e) => return Some(format!("{name} refused: {e}")),
    }
    // With `[settings] input_pause` the user-input guard is looked at on every live call.
    match guard_text(mode, session.as_deref_mut()) {
        Ok(None) if matches!(name, "live_end" | "session_end") => {
            let Some(session) = session else {
                return Some("no live link".into());
            };
            match with_driver(mode, Some(session), |ctx, driver, link| {
                driver.verify_end_target(ctx, link)
            }) {
                Ok(status) => {
                    session.live.verified_end = Some(status);
                    None
                }
                Err(e) => Some(format!("{name} refused: {e}")),
            }
        }
        Ok(None) => None,
        Ok(Some((_, text))) => Some(format!("{name} refused: {text}")),
        Err(e) => Some(format!("{name} refused: {e}")),
    }
}

impl GoalsServer {
    /// Whether this server offers the live session tools: an Autopilot run whose fence
    /// allows live play, with its live tools open.
    pub(crate) fn offers_live_sessions(&self) -> bool {
        self.autopilot
            .as_ref()
            .is_some_and(|m| m.fence().live_allowed())
            && self.is_live_active()
    }

    /// After `live_end` or `session_end` ran in autopilot mode: they sent `end`
    /// themselves, so the driver finishes the session that was up.
    pub(crate) fn follow_game_end(&mut self, tool: &str, result: &Value) {
        if !matches!(tool, "live_end" | "session_end") || result["isError"] == true {
            return;
        }
        if let Some(mode) = self.autopilot.as_mut() {
            let (ctx, driver) = mode.live_parts();
            let _ = driver.ended_elsewhere(&ctx, tool);
        }
    }

    /// Ends the live session that is up, with `reason` as its record's end reason and
    /// `why` as its note: the path a hazard on screen takes. Nothing is up: an error.
    ///
    /// # Errors
    /// No live session is up, or its end cannot be recorded.
    #[allow(dead_code)]
    pub(crate) fn end_live_session(&mut self, reason: &str, why: &str) -> Result<Value, String> {
        let Some(mode) = self.autopilot.as_mut() else {
            return Err("live sessions exist only in an Autopilot run".into());
        };
        with_driver(mode, self.live_session.as_mut(), |ctx, driver, link| {
            driver.end(ctx, link, reason, why)
        })
        .map_err(|e| e.to_string())
    }

    /// Ends any live session that is up, because the server is closing. The server
    /// binary calls it when its input ends.
    pub fn shutdown_live(&mut self) {
        if let Some(mode) = self.autopilot.as_mut() {
            with_driver(mode, self.live_session.as_mut(), |ctx, driver, link| {
                driver.shutdown(ctx, link);
            });
        }
    }

    /// A test seam: the session driver's world (clock, process list, launcher, folders).
    #[doc(hidden)]
    pub fn set_live_world(&mut self, world: LiveWorld) {
        if let Some(mode) = self.autopilot.as_mut() {
            mode.set_live_world(world);
        }
    }

    /// A test seam: forget the live session that is up without ending it, as if this
    /// process had died.
    #[doc(hidden)]
    pub fn abandon_live_session(&mut self) {
        if let Some(mode) = self.autopilot.as_mut() {
            mode.live_parts().1.abandon();
        }
    }
}
