//! `harvest_registries` in autopilot mode: a live harvest of the build's registries,
//! merged into the offline catalog.
//!
//! Some builds keep their names and registries out of the file: Unreal Engine's reflection
//! and the registration tables filled at start-up are built when the game starts, so the
//! catalog read from the file is thin (`recon.json`'s `thin_catalog`). The recorder's
//! harvest reads them from the running game. This tool takes one through the session
//! driver: a live session of kind `harvest` (the owner's consent as the mission asks, the
//! preflight, the save backup, the self-test with `-HarvestOnly`), waits for it to finish,
//! checks each `harvest-*.json` it left (format, and that it was taken of this EXE),
//! merges them with the project's earlier harvests of this build, writes the result to the
//! run folder (`harvests/<exe-sha-prefix>.json`, private) and loads it into the server, so
//! the offline tools (`anchor_search`, `function_inspect`) see the names at once.
//!
//! **The line.** The recorder's harvest copies the game's own module out of memory. On a
//! build whose code is scrambled on disk that copy is the restored code, and taking it gets
//! around the protection. Autopilot never takes a live harvest of a build with any opaque
//! code section: the fence refuses the call ([`sledgehammer_autopilot::fence::Fence`]), and
//! this tool checks the same rule again before anything starts.
//!
//! The tool is a live tool for the fence and the journal, but it needs no live session
//! up: it starts its own, and it refuses when one is up already. It answers counts only.

use std::path::{Component, Path};
use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::harvest::{
    earlier, merge_all, opaque_refusal, thinness, CatalogThinness, HarvestCounts, HarvestFile,
    HARVEST_LINE, HARVEST_SCHEMA, HARVEST_TOOL,
};
use sledgehammer_autopilot::journal::{hash_value, NewEntry, Status};
use sledgehammer_autopilot::launch::SessionKind;
use sledgehammer_autopilot::live_session::{end_reason, read_records, LiveError, LIVE_STAGE};

use crate::autopilot::{error_result, ok_result, Ran};
use crate::goals_server::GoalsServer;
use crate::live_driver::with_driver;

/// The tool this module adds.
pub const HARVEST_TOOL_NAMES: &[&str] = &[HARVEST_TOOL];

/// Longest reason, in characters (the consent request keeps 300 of them).
const MAX_REASON: usize = 600;

/// How often the wait for the harvest looks at the launcher.
const HARVEST_POLL: Duration = Duration::from_secs(2);

/// Skipped files named in an answer.
const MAX_SKIPPED_SHOWN: usize = 5;

/// The tool definition.
pub(crate) fn tool() -> Value {
    json!({
        "name": HARVEST_TOOL,
        "description": "Take a live harvest of this build's registries and merge it into the offline catalog, for a build whose names and registries are built when the game starts (Unreal Engine's reflection, registration tables filled at start-up) so recon's thin_catalog share is low. It starts a live session of kind harvest itself (the owner's consent as the mission asks; one session at a time, so end a live session that is up first), waits for the self-test's harvest to finish (a crash or the session time limit is a failure and nothing is merged), checks each harvest file it left against this EXE's SHA-256, merges them with the project's earlier harvests of this build, keeps the result private in the run folder, and loads it so anchor_search, function_inspect and the other offline tools see the new names. Answers counts only: strings, classes, registries and call edges before and after. REFUSED, always, for a build with any opaque (packed or encrypted) code section: a live harvest copies the game's module out of memory, and there that copy is the restored code, so taking it would get around the protection. Blocks until the harvest ends.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_REASON,
                    "description": "Why the run needs a harvest now, in a sentence or two. The owner reads it in the consent request (paths and user names masked, at most 300 characters)."
                }
            },
            "required": ["reason"],
            "additionalProperties": false
        },
        "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
    })
}

/// Why a harvest did not come to an end: refused by a rule, or failed.
struct Stopped {
    refused: bool,
    text: String,
}

impl Stopped {
    fn refused(text: impl Into<String>) -> Self {
        Self {
            refused: true,
            text: text.into(),
        }
    }

    fn failed(text: impl Into<String>) -> Self {
        Self {
            refused: false,
            text: text.into(),
        }
    }
}

impl From<LiveError> for Stopped {
    fn from(e: LiveError) -> Self {
        match e {
            LiveError::Refused(t) => Self::refused(t),
            LiveError::Failed(t) => Self::failed(t),
        }
    }
}

/// The reason argument, checked.
fn reason_arg(args: &Value) -> Result<String, String> {
    let map = args.as_object().ok_or("arguments must be an object")?;
    if let Some(key) = map.keys().find(|k| k.as_str() != "reason") {
        return Err(format!(
            "unknown argument '{key}'; {HARVEST_TOOL} takes reason"
        ));
    }
    let reason = map
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .ok_or("reason (non-empty string) is required")?;
    if reason.chars().count() > MAX_REASON {
        return Err(format!("reason is longer than {MAX_REASON} characters"));
    }
    Ok(reason.to_owned())
}

/// The thin-catalog number without its definition (recon's `thin_catalog` has that).
fn thin_json(t: &CatalogThinness) -> Value {
    json!({ "functions": t.functions, "named_or_anchored": t.named_or_anchored, "share": t.share })
}

/// A folder name from the session record that stays inside the run folder.
fn inside(rel: &str) -> bool {
    !rel.is_empty()
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

impl GoalsServer {
    /// `harvest_registries`.
    pub(crate) fn tool_harvest_registries(&mut self, args: &Value) -> Ran {
        if !self.offers_live_sessions() {
            return Err(format!(
                "{HARVEST_TOOL} works only in an Autopilot run whose fence allows live play, with live tools"
            ))
            .into();
        }
        let reason = match reason_arg(args) {
            Ok(r) => r,
            Err(e) => return Err(e).into(),
        };
        let Some(mode) = self.autopilot.as_ref() else {
            return Err(format!("{HARVEST_TOOL} exists only in an Autopilot run")).into();
        };
        let started = match mode.journal().append(
            NewEntry::new(LIVE_STAGE, HARVEST_LINE, Status::Started)
                .tool(HARVEST_TOOL)
                .inputs(hash_value(args)),
        ) {
            Ok(e) => e,
            Err(e) => {
                return Err(format!(
                    "the run journal cannot be written ({e}), so no harvest was taken"
                ))
                .into()
            }
        };
        let outcome = self.harvest_run(&reason);
        let (status, result, note) = match outcome {
            Ok((answer, note)) => (Status::Done, ok_result(answer), note),
            Err(s) => {
                let status = if s.refused {
                    Status::Refused
                } else {
                    Status::Failed
                };
                let note = format!("{}: {}", status.as_str(), s.text);
                (status, error_result(&s.text), note)
            }
        };
        if let Some(mode) = self.autopilot.as_ref() {
            let output = result
                .get("structuredContent")
                .or_else(|| result.get("content"))
                .cloned()
                .unwrap_or(Value::Null);
            let _ = mode.journal().append(
                NewEntry::ending(&started, status)
                    .outputs(hash_value(&output))
                    .note(note.clone()),
            );
        }
        Ran {
            result,
            status: Some(status),
            note: Some(note),
        }
    }

    /// The harvest: the rule, the session, the wait, the files, the merge, the load.
    /// Returns the answer and the journal's note.
    #[allow(clippy::too_many_lines)]
    fn harvest_run(&mut self, reason: &str) -> Result<(Value, String), Stopped> {
        let Some(mode) = self.autopilot.as_mut() else {
            return Err(Stopped::failed("autopilot mode ended"));
        };
        // The line: no live harvest of a build with any opaque code section.
        if let Some(text) = opaque_refusal(mode.fence().opaque_ranges()) {
            return Err(Stopped::refused(text));
        }
        if let Some(why) = mode.fence().live().refused_because() {
            return Err(Stopped::refused(format!(
                "the fence's live verdict refuses live play in this run, so no harvest: {why}"
            )));
        }
        let before_harvest = self.workspace.harvest().clone();
        let before = HarvestCounts::of(&before_harvest);
        let before_thin = thinness(&before_harvest.catalog);
        drop(before_harvest);

        // The session: consent, preflight, backup, launch. A session already up refuses.
        let Some(mode) = self.autopilot.as_mut() else {
            return Err(Stopped::failed("autopilot mode ended"));
        };
        let up = with_driver(mode, self.live_session.as_mut(), |ctx, driver, link| {
            driver.start(ctx, SessionKind::Harvest, reason, link)
        })?;
        let n = up
            .get("session")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| Stopped::failed("the session driver named no session"))?;

        // The wait for the launcher to exit (the harvest finished), the time limit, or a
        // pause or stop of the run.
        loop {
            let Some(mode) = self.autopilot.as_mut() else {
                return Err(Stopped::failed("autopilot mode ended"));
            };
            if let Ok(Some(halt)) = mode.check_halt() {
                let _ = with_driver(mode, self.live_session.as_mut(), |ctx, driver, link| {
                    driver.end(
                        ctx,
                        link,
                        end_reason::ENDED,
                        "the run was paused or stopped",
                    )
                });
                return Err(Stopped::failed(format!(
                    "the run is {}: {}. The harvest session was ended and nothing was merged",
                    if halt.is_pause() { "paused" } else { "stopped" },
                    halt.reason()
                )));
            }
            let up = with_driver(mode, self.live_session.as_mut(), |ctx, driver, link| {
                driver.poll(ctx, link)
            })?;
            if !up {
                break;
            }
            mode.live_sleep(HARVEST_POLL);
        }

        // How the session ended.
        let Some(mode) = self.autopilot.as_mut() else {
            return Err(Stopped::failed("autopilot mode ended"));
        };
        let (ctx, _) = mode.live_parts();
        let sha = ctx.recon.exe_sha256.to_ascii_lowercase();
        let minutes = ctx.mission.live.session_minutes;
        let run_path = ctx.dir.path().to_path_buf();
        let record = read_records(ctx.dir)
            .map_err(Stopped::failed)?
            .into_iter()
            .find(|r| r.n == n)
            .ok_or_else(|| Stopped::failed(format!("session {n} left no record")))?;
        let ended = record.end_reason.as_deref().unwrap_or("unknown");
        if ended != end_reason::HARVEST_FINISHED {
            let exit = record
                .exit_code
                .map_or_else(String::new, |c| format!(" (exit code {c})"));
            let text = match ended {
                end_reason::CRASH => format!(
                    "the game exited before the harvest finished{exit}: session {n} counts as a crash toward the run's stop rule, and nothing was merged"
                ),
                end_reason::TIME_LIMIT => format!(
                    "the harvest did not finish within [live] session_minutes ({minutes}): the launcher was ended and nothing was merged"
                ),
                other => format!(
                    "the harvest session ended as {other} before its harvest finished, and nothing was merged"
                ),
            };
            return Err(Stopped::failed(text));
        }

        // The files the session left, checked against this EXE.
        let out_rel = record
            .selftest_out
            .as_deref()
            .filter(|r| inside(r))
            .ok_or_else(|| Stopped::failed("the session names no output folder in the run"))?;
        let found = crate::scan_recordings(&run_path.join(out_rel), &sha);
        let skipped = found.skipped.len();
        let Some(new) = found.harvest else {
            let wrong_build = found.skipped.iter().any(|s| s.contains("another build"));
            let shown: Vec<&str> = found
                .skipped
                .iter()
                .take(MAX_SKIPPED_SHOWN)
                .map(String::as_str)
                .collect();
            let text = if wrong_build {
                format!(
                    "refused: the harvest was taken of another build than this EXE, so nothing was merged ({})",
                    shown.join("; ")
                )
            } else if skipped == 0 {
                "the harvest finished but left no harvest-*.json file in the session's output folder, so nothing was merged".to_owned()
            } else {
                format!(
                    "the harvest left no usable harvest file ({skipped} skipped: {}), so nothing was merged",
                    shown.join("; ")
                )
            };
            return Err(if wrong_build {
                Stopped::refused(text)
            } else {
                Stopped::failed(text)
            });
        };
        let files = found.harvest_files;

        // The merge with the project's earlier harvests of this build, then the private file.
        let earlier = earlier(&run_path, &sha);
        let earlier_used = earlier.files.len();
        let mut sources: Vec<String> = earlier
            .files
            .iter()
            .flat_map(|f| f.sources.iter().cloned())
            .collect();
        sources.push(format!("session {n}: {files} harvest file(s)"));
        let merged = merge_all(earlier.files, new)
            .map_err(|e| Stopped::failed(format!("the harvests do not merge: {e}")))?;
        let after = HarvestCounts::of(&merged);
        let after_thin = thinness(&merged.catalog);
        let file = HarvestFile {
            schema: HARVEST_SCHEMA.to_owned(),
            exe_sha256: sha,
            sources,
            harvest: merged.clone(),
        }
        .write(&run_path)
        .map_err(|e| Stopped::failed(format!("the merged harvest cannot be written: {e}")))?;

        // Load it: the offline tools now, and the live session's names.
        self.workspace.use_harvest(merged.clone()).map_err(|e| {
            Stopped::failed(format!(
                "the merged harvest is kept in {file} but cannot be loaded: {e}"
            ))
        })?;
        if let Some(s) = self.live_session.as_mut() {
            s.use_harvest(merged).map_err(|e| {
                Stopped::failed(format!(
                    "the merged harvest is kept in {file} but the live names cannot use it: {e}"
                ))
            })?;
        }

        let note = format!(
            "session {n}: {files} harvest file(s) merged with {earlier_used} earlier; {}",
            before.change_text(after)
        );
        let answer = json!({
            "session": n,
            "harvest_files_merged": files,
            "harvest_files_skipped": skipped,
            "earlier_harvests_merged": earlier_used,
            "earlier_harvests_unusable": earlier.unusable.len(),
            "before": before,
            "after": after,
            "thin_catalog_before": thin_json(&before_thin),
            "thin_catalog_after": thin_json(&after_thin),
            "file": file,
            "next": "the offline tools (anchor_search, function_inspect, goal_brief) see the merged names now; the file stays private in the run folder",
        });
        Ok((answer, note))
    }
}
