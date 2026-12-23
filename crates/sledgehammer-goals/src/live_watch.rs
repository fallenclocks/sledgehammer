//! Guided Live Watchpoint workflow (`goals watch`) over `sledgehammer-recorder`'s named pipe.
//!
//! Wraps memory scanning (`memscan`), hardware debug-register watchpoints (`DR0..=DR3`),
//! hit recording, disk-verified [`Signature::FieldInsn`] promotion, automatic sibling
//! `struct_slice` fan-out, and automatic HITL self-replication logging into a resumable,
//! engine-pack-hazard-gated CLI/library flow.
//!
//! Session state persists privately under `<project>/live/watch-session.json` so separate
//! terminal commands (`goals watch scan` -> `goals watch arm` -> `goals watch hits` ->
//! `goals watch promote`) chain seamlessly while clearing stale recorded hits whenever the
//! game restarts or a new watch is armed.

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_index::{
    inventory, project,
    watch_promote::{
        promote_recorded_hit, Access, RecordedHit, WatchKind, WatchSpec, WatchValueType,
        WatchpointObservation, WatchpointObservationBatch, PIPE_NAME,
        WATCHPOINT_OBSERVATION_SCHEMA, WATCH_SLOTS,
    },
};
use sledgehammer_scan::{rtti::undecorate_type_name, sig::Signature, PeImage, TargetKind};

use crate::{
    approvals::{
        check_watched_function, evidence_is_for_candidate, record_replication_attempt,
        NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
    },
    attest::{tool_names, Attestation},
    goals::{
        EvidenceItem, EvidenceKind, EvidenceStance, FieldValueType, GoalCandidate, GoalFieldSpec,
    },
    goals_ops::GoalWorkspace,
};

pub mod marked_save;

/// Subdirectory inside `<project>/` holding private live watchpoint session state.
pub const LIVE_DIR: &str = "live";
/// Resumable watchpoint session state file inside `<project>/live/`.
pub const WATCH_SESSION_FILE: &str = "watch-session.json";
/// Promoted watchpoint observations batch file inside `<project>/live/`.
pub const WATCH_OBSERVATIONS_FILE: &str = "watchpoint-observations.json";
/// Schema identifier for `<project>/live/watch-session.json`.
pub const WATCH_SESSION_SCHEMA: &str = "sledgehammer.watch-session/1";

const MAX_SESSION_BYTES: u64 = 8 * 1024 * 1024;
const PIPE_GONE_WAIT: Duration = Duration::from_millis(500);
const PIPE_BUSY_WAIT: Duration = Duration::from_secs(5);
const PIPE_RETRY: Duration = Duration::from_millis(5);
const ERROR_PIPE_BUSY: i32 = 231;

/// Pluggable JSON-line transport to the live recorder pipe (real Windows named pipe or test mock).
pub type LivePipeLink = Box<dyn FnMut(&Value) -> Result<Value, String> + Send>;

/// Persistent CLI watchpoint session stored privately at `<project>/live/watch-session.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSessionState {
    /// Always [`WATCH_SESSION_SCHEMA`].
    pub schema: String,
    /// Project build SHA-256.
    pub build: String,
    /// Named pipe name (without `\\.\pipe\`).
    pub pipe_name: String,
    /// Active scalar value type used for scans and watch decoding.
    pub watch_type: WatchValueType,
    /// Observed running game session (`pid:module_base`); restarts invalidate recorded hits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_session: Option<String>,
    /// The type the last watch was armed for, which its recorded hits hold. A scan started
    /// since then may have changed [`Self::watch_type`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub armed_type: Option<WatchValueType>,
    /// Last armed hardware watchpoint specs (`DR0..=DR3`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub armed_specs: Vec<Option<WatchSpec>>,
    /// Recorded hits keyed by instruction RVA since the last `arm`.
    #[serde(default)]
    pub recorded: BTreeMap<u32, Vec<RecordedHit>>,
}

impl WatchSessionState {
    fn new(build: String, pipe_name: String) -> Self {
        Self {
            schema: WATCH_SESSION_SCHEMA.to_owned(),
            build,
            pipe_name,
            watch_type: WatchValueType::I32,
            game_session: None,
            armed_type: None,
            armed_specs: Vec::new(),
            recorded: BTreeMap::new(),
        }
    }

    /// The type of the values in [`Self::recorded`].
    fn recorded_type(&self) -> WatchValueType {
        self.armed_type.unwrap_or(self.watch_type)
    }
}

/// Parameters for `goals watch scan`.
#[derive(Debug, Clone)]
pub struct WatchScanParams {
    /// Scalar type (`Some` starts a fresh `scan_first`; `None` narrows via `scan_next`).
    pub value_type: Option<WatchValueType>,
    /// Filter operation (`exact`, `range`, `any`, `changed`, `unchanged`, `increased`,
    /// `decreased`, `increased_by`, `decreased_by`).
    pub op: String,
    /// Single value for `exact` / `increased_by` / `decreased_by`.
    pub value: Option<f64>,
    /// Inclusive range bounds `(min, max)` for `range`.
    pub range: Option<(f64, f64)>,
    /// Optional float comparison tolerance for `scan_first`.
    pub tolerance: Option<f64>,
}

/// Parameters for `goals watch promote`.
#[derive(Debug, Clone)]
pub struct WatchPromoteParams {
    /// Target goal ID in `<project>/goals.json`.
    pub goal_id: String,
    /// Instruction RVA observed in `goals watch hits`.
    pub insn_rva: u32,
    /// Optional override for the struct owner class name (falls back to RTTI `class` from the hit).
    pub owner_override: Option<String>,
    /// Optional scalar type label (falls back to the session's `watch_type`).
    pub value_type_override: Option<WatchValueType>,
    /// Optional custom observation batch output path inside `<project>/live/`.
    pub out_filename: Option<String>,
}

/// Stateful guided live watchpoint client backed by a verified [`GoalWorkspace`].
pub struct WatchClient<'a> {
    workspace: &'a mut GoalWorkspace,
    link: LivePipeLink,
    pipe_name: String,
    session: WatchSessionState,
    build_verified_on_pipe: bool,
}

impl<'a> WatchClient<'a> {
    /// Opens a guided watchpoint client bound to `workspace` and the real Windows named pipe
    /// `\\.\pipe\<pipe_name>` (default [`PIPE_NAME`]).
    ///
    /// # Errors
    /// Fails closed if an attached engine pack refuses live discovery probes, or if existing
    /// session state on disk is malformed or symlinked.
    pub fn open(
        workspace: &'a mut GoalWorkspace,
        pipe_name: Option<String>,
    ) -> Result<Self, String> {
        let name = pipe_name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| PIPE_NAME.to_owned());
        let link = named_pipe_link(name.clone());
        Self::open_with_link(workspace, name, link)
    }

    /// Opens a guided watchpoint client with a caller-supplied transport (for deterministic tests).
    ///
    /// # Errors
    /// Fails closed if an attached engine pack refuses live discovery probes, or if existing
    /// session state on disk is malformed or symlinked.
    pub fn open_with_link(
        workspace: &'a mut GoalWorkspace,
        pipe_name: String,
        link: LivePipeLink,
    ) -> Result<Self, String> {
        if let Some(why) = workspace.probes_refused() {
            return Err(format!(
                "live watchpoint probes refused by engine-pack hazard: {why}"
            ));
        }
        let session = load_or_init_session(workspace.project_dir(), workspace.build(), &pipe_name)?;
        Ok(Self {
            workspace,
            link,
            pipe_name,
            session,
            build_verified_on_pipe: false,
        })
    }

    /// Queries the running game's `status`, verifying exact build SHA-256 match and tracking
    /// game session restarts.
    ///
    /// # Errors
    /// Fails closed on pipe error, build mismatch, or session-state IO error.
    pub fn status(&mut self) -> Result<Value, String> {
        self.build_verified_on_pipe = false;
        let reply = self.ask(&json!({ "cmd": "status" }))?;
        self.save_session()?;
        Ok(json!({
            "pipe": self.pipe_name,
            "build": self.workspace.build(),
            "watch_type": self.session.watch_type.as_str(),
            "game_session": self.session.game_session,
            "recorded_insns": self.session.recorded.len(),
            "status": reply,
        }))
    }

    /// Starts a fresh memory scan (`--type` supplied) or narrows the active scan (`--type` omitted).
    ///
    /// # Errors
    /// Fails closed on invalid filter arguments, build mismatch, or pipe errors.
    pub fn scan(&mut self, params: &WatchScanParams) -> Result<Value, String> {
        let filter = build_filter_json(params)?;
        let req = match params.value_type {
            Some(ty) => {
                let mut r = json!({ "cmd": "scan_first", "ty": ty, "filter": filter });
                if let Some(tol) = params.tolerance {
                    r["tolerance"] = json!(tol);
                }
                self.session.watch_type = ty;
                r
            }
            None => json!({ "cmd": "scan_next", "filter": filter }),
        };
        let mut reply = self.ask(&req)?;
        self.save_session()?;
        reply["watch_type"] = json!(self.session.watch_type.as_str());
        reply["next"] = json!(match reply.get("candidates").and_then(Value::as_u64) {
            Some(0) => "0 candidates remain: restart with --type, a wider --op range, or try f32 instead of i32",
            Some(1..=4) => "1-4 candidates remain: inspect with `goals watch candidates` (optionally verify with `write`), then arm watchpoints via `goals watch arm`",
            _ => "Change the value in-game (spend gold, take damage, fire weapon), then narrow with `goals watch scan --op decreased|increased|changed|exact` (without --type)",
        });
        Ok(reply)
    }

    /// Lists remaining scan candidates and their current live values.
    ///
    /// # Errors
    /// Fails closed on pipe errors or build mismatch.
    pub fn candidates(&mut self, offset: usize, limit: usize) -> Result<Value, String> {
        let clamped = limit.clamp(1, 200);
        let reply = self.ask(&json!({
            "cmd": "candidates",
            "offset": offset,
            "limit": clamped,
        }))?;
        Ok(reply)
    }

    /// Writes a test value to one candidate address to confirm it changes what appears on screen.
    ///
    /// # Errors
    /// Fails closed on invalid address, build mismatch, or pipe errors.
    pub fn write(
        &mut self,
        addr: u64,
        value: f64,
        ty_override: Option<WatchValueType>,
    ) -> Result<Value, String> {
        if addr == 0 {
            return Err("write address must be non-zero".into());
        }
        let ty = ty_override.unwrap_or(self.session.watch_type);
        let reply = self.ask(&json!({
            "cmd": "write",
            "addr": addr,
            "ty": ty,
            "value": value,
        }))?;
        Ok(reply)
    }

    /// Arms 1 to 4 hardware watchpoints (`DR0..=DR3`) on all game threads and clears earlier
    /// recorded hits so only hits from this watch can be promoted.
    ///
    /// # Errors
    /// Fails closed if `addrs` is empty or exceeds 4, any address is unaligned, or the pipe fails.
    pub fn arm(
        &mut self,
        addrs: &[u64],
        kind: WatchKind,
        ty_override: Option<WatchValueType>,
    ) -> Result<Value, String> {
        if addrs.is_empty() || addrs.len() > WATCH_SLOTS {
            return Err(format!(
                "arm requires 1 to {WATCH_SLOTS} addresses (got {})",
                addrs.len()
            ));
        }
        let ty = ty_override.unwrap_or(self.session.watch_type);
        let places: Vec<_> = addrs.iter().map(|&addr| (addr, ty)).collect();
        let mut reply = self.arm_specs(&places, kind)?;
        reply["watch_type"] = json!(ty.as_str());
        reply["next"] = json!(
            "Trigger the value change once in-game, then run `goals watch hits` to inspect the writing instruction(s)."
        );
        Ok(reply)
    }

    /// Arms a watchpoint for each address and type, and forgets the hits of the last ones.
    fn arm_specs(
        &mut self,
        places: &[(u64, WatchValueType)],
        kind: WatchKind,
    ) -> Result<Value, String> {
        let mut specs = Vec::with_capacity(places.len());
        for &(addr, ty) in places {
            let spec = WatchSpec {
                addr,
                len: ty.size(),
                kind,
            };
            if let Some(problem) = spec.problem() {
                return Err(problem);
            }
            specs.push(spec);
        }
        let Some(&(_, ty)) = places.first() else {
            return Err("nothing to watch".into());
        };
        self.session.watch_type = ty;
        let reply = self.ask(&json!({ "cmd": "watch", "specs": specs }))?;
        self.session.armed_type = Some(ty);
        self.session.armed_specs = specs.into_iter().map(Some).collect();
        self.session.recorded.clear();
        self.save_session()?;
        Ok(reply)
    }

    /// Disarms active hardware watchpoints while preserving recorded hits so
    /// `hits -> stop -> promote` works cleanly (even after closing the game).
    ///
    /// # Errors
    /// Fails closed on pipe or session-state errors.
    pub fn stop(&mut self) -> Result<Value, String> {
        let reply = self.ask(&json!({ "cmd": "unwatch" }))?;
        self.session.armed_specs.clear();
        self.save_session()?;
        Ok(reply)
    }

    /// Reads watchpoint hits from the game, persists decoded [`RecordedHit`] records into
    /// `<project>/live/watch-session.json`, and enriches each function frame with project context.
    ///
    /// # Errors
    /// Fails closed on pipe error, build mismatch, or session-state IO error.
    pub fn hits(&mut self) -> Result<Value, String> {
        let raw = self.ask(&json!({ "cmd": "hits" }))?;
        self.record_hits_from_reply(&raw);
        self.save_session()?;

        let ty = self.session.recorded_type();
        let redact = self.workspace.redact();
        let hits: Vec<Value> = raw
            .get("hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|h| {
                let functions: Vec<Value> = h
                    .get("functions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|f| match f.as_u64().and_then(|v| u32::try_from(v).ok()) {
                        Some(rva) => {
                            let mut entry = json!({ "rva": format!("0x{rva:X}") });
                            if let Some(label) = self.workspace.label_for_rva(rva) {
                                entry["name"] = json!(label);
                            }
                            entry
                        }
                        None => Value::Null,
                    })
                    .collect();
                let bits = |k: &str| h.get(k).and_then(Value::as_u64).unwrap_or(0);
                let mut row = json!({
                    "watch": h.get("slot"),
                    "count": h.get("count"),
                    "functions": functions,
                    "old": ty.decode_bits(bits("old_bits")),
                    "new": ty.decode_bits(bits("last_bits")),
                });
                if let Some(a) = h.get("access").filter(|a| a.is_object()) {
                    let mut a = a.clone();
                    if let Some(c) = a.get("class").and_then(Value::as_str).map(str::to_owned) {
                        let clean = undecorate_type_name(&c);
                        a["class"] = json!(if redact {
                            self.workspace.redact_text(&clean)
                        } else {
                            clean
                        });
                    }
                    for k in ["insn_rva", "global_rva", "vtable_rva"] {
                        if let Some(r) = a.get(k).and_then(Value::as_u64) {
                            a[k] = json!(format!("0x{r:X}"));
                        }
                    }
                    if let Some(o) = a.get("offset").and_then(Value::as_i64) {
                        a["offset"] = json!(format!("0x{o:X}"));
                    }
                    row["access"] = a;
                }
                row
            })
            .collect();

        Ok(json!({
            "build": self.workspace.build(),
            "watch_type": ty.as_str(),
            "redacted": redact,
            "state": raw.get("state"),
            "recorded_insns": self.session.recorded.keys().map(|r| format!("0x{r:X}")).collect::<Vec<_>>(),
            "hits": hits,
            "next": "Pick the field-access instruction RVA (form = field) and run `goals watch promote --goal <id> --insn-rva <0x...> --exe <game.exe>` to synthesize FieldInsn, mark Observed Live, and fan out sibling struct fields.",
        }))
    }

    /// Promotes a previously recorded watchpoint hit at `params.insn_rva` into:
    /// 1. A disk-verified [`WatchpointObservation`] with a unique [`Signature::FieldInsn`],
    /// 2. An updated **`ObservedLive`** goal in `<project>/goals.json` (verified on `--exe`),
    /// 3. An automatic [`ReplicationAttempt`] (`LiveWatchpoint` -> `Confirmed`) in
    ///    `<project>/approvals/replications.jsonl`, and
    /// 4. An automatic static sibling **`struct_slice`** fan-out across the owner class/function.
    ///
    /// # Errors
    /// Fails closed if `--exe` was not loaded on `workspace`, `goal_id` is unknown, no hit was
    /// recorded at `insn_rva` since the last `arm`, disk bytes/width disagree with what ran, or
    /// the goal names another function than the one the hit was in ([`check_watched_function`]).
    pub fn promote(&mut self, params: &WatchPromoteParams) -> Result<Value, String> {
        self.workspace.reload_goals()?;
        let exe_bytes = self
            .workspace
            .exe_bytes()
            .ok_or("goals watch promote requires --exe <game.exe> matching the project build")?
            .to_vec();
        let build = self.workspace.build().to_owned();
        let revision = self.workspace.revision().to_owned();
        let project_dir = self.workspace.project_dir().to_path_buf();

        let goal = self
            .workspace
            .catalog_mut()
            .get(&params.goal_id)
            .ok_or_else(|| format!("unknown goal '{}'", params.goal_id))?
            .clone();

        let candidates = self
            .session
            .recorded
            .get(&params.insn_rva)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no recorded hit at 0x{:X} since the last watch was armed: run `goals watch arm`, trigger the value change, run `goals watch hits`, then promote",
                    params.insn_rva
                )
            })?;

        let image = PeImage::from_file_bytes(&exe_bytes).map_err(|e| e.to_string())?;
        let mut first_err: Option<String> = None;
        let mut promoted: Option<WatchpointObservation> = None;
        for hit in &candidates {
            match promote_recorded_hit(&image, &build, &goal.id, Some(&goal.domain), hit) {
                Ok(obs) => {
                    promoted = Some(obs);
                    break;
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        let obs = promoted.ok_or_else(|| {
            first_err
                .unwrap_or_else(|| "no recorded hit at this instruction passed promotion".into())
        })?;

        check_watched_function(&goal, obs.fn_rva)?;

        // Persist observation into `<project>/live/<out_filename>`.
        let out_name = params
            .out_filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(WATCH_OBSERVATIONS_FILE);
        validate_plain_filename(out_name)?;
        let obs_path = persist_observation(&project_dir, out_name, &build, &obs)?;

        let ty_used = params
            .value_type_override
            .unwrap_or_else(|| self.session.recorded_type());
        let owner_raw = params
            .owner_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| obs.owner_class.as_deref().map(undecorate_type_name));
        let width_tag = match obs.width {
            1 => "u8",
            2 => "u16",
            4 => "u32",
            8 => "u64",
            _ => "u32",
        };
        let contract = owner_raw.as_deref().map(|owner| {
            let clean_owner: String = owner
                .chars()
                .filter(|c| !matches!(c, '+' | ':' | '\n' | '\r'))
                .collect();
            format!("{clean_owner}+0x{:X}:{width_tag}", obs.offset)
        });

        let base_reg = match &obs.signature {
            Signature::FieldInsn { base_reg, .. } => *base_reg,
            _ => None,
        };

        let existing_ce = goal
            .candidate
            .as_ref()
            .filter(|c| c.rva == Some(obs.offset) && c.fn_rva == Some(obs.fn_rva))
            .and_then(|c| c.counterevidence.clone())
            .unwrap_or_else(|| {
                format!(
                    "Hardware watchpoint isolated 0x{:X} ({}x hits on exact watched address, width {}B); overlapping and non-field accesses rejected.",
                    obs.insn_rva, obs.hit_count, obs.width
                )
            });

        let field_value_type = {
            let from_watch = FieldValueType::from_watch_value_type(ty_used);
            if from_watch.size() == u64::from(obs.width) {
                from_watch
            } else if params.value_type_override.is_some() {
                return Err(format!(
                    "--value-type {} ({}B) disagrees with observed instruction width {}B",
                    ty_used.as_str(),
                    from_watch.size(),
                    obs.width
                ));
            } else {
                match obs.width {
                    1 => FieldValueType::U8,
                    2 => FieldValueType::U16,
                    4 => FieldValueType::U32,
                    8 => FieldValueType::U64,
                    _ => from_watch,
                }
            }
        };
        let field_owner = owner_raw.clone().unwrap_or_else(|| {
            goal.id
                .split('.')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("game")
                .to_owned()
        });
        let field_spec = GoalFieldSpec {
            owner: field_owner,
            value_type: field_value_type,
        };

        let candidate_update = if goal.kind == TargetKind::FieldOffset {
            Some(GoalCandidate {
                kind: TargetKind::FieldOffset,
                rva: Some(obs.offset),
                fn_rva: Some(obs.fn_rva),
                signatures: vec![obs.signature.clone()],
                contract,
                field_spec: Some(field_spec),
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(existing_ce),
            })
        } else {
            None
        };

        // This code path promotes the recorded hit and verifies it on disk, so it attests both
        // the evidence and the replication it logs.
        let attested_by = Attestation::tool(tool_names::WATCH_PROMOTE, env!("CARGO_PKG_VERSION"))?;
        let ev_item = EvidenceItem {
            id: format!("wp:{}:0x{:X}", goal.id, obs.insn_rva),
            kind: EvidenceKind::LiveWatchpoint,
            stance: EvidenceStance::Supporting,
            summary: format!(
                "Hardware watchpoint hit {}x at 0x{:X} (fn 0x{:X}, offset +0x{:X}, width {}B, type {}).",
                obs.hit_count,
                obs.insn_rva,
                obs.fn_rva,
                obs.offset,
                obs.width,
                ty_used.as_str()
            ),
            source_ref: format!("watchpoint:fn:0x{:08X}@0x{:X}", obs.fn_rva, obs.insn_rva),
            build: build.clone(),
            project_revision: Some(revision),
            target_value: if goal.kind == TargetKind::FieldOffset {
                Some(obs.offset)
            } else {
                Some(obs.fn_rva)
            },
            stale: false,
            attested_by: Some(attested_by.clone()),
        };

        let updated = self.workspace.catalog_mut().record_live_observation(
            &goal.id,
            candidate_update,
            ev_item.clone(),
        )?;
        let updated_status = updated.status;
        // An approved goal keeps its candidate and is held when the hit shows another one.
        let for_candidate = evidence_is_for_candidate(updated, &ev_item);

        let verified = if self
            .workspace
            .catalog_mut()
            .get(&goal.id)
            .and_then(|g| g.candidate.as_ref())
            .is_some_and(|c| !c.signatures.is_empty())
        {
            Some(
                self.workspace
                    .catalog_mut()
                    .verify_goal(&goal.id, &image, &build)?,
            )
        } else {
            None
        };
        self.workspace.save_goals()?;

        // Log the check for the judge, unless the goal's candidate is not what was checked.
        let attempt = for_candidate.then(|| NewReplicationAttempt {
                goal_id: goal.id.clone(),
                strategy: ReplicationStrategy::LiveWatchpoint,
                hypothesis: format!(
                    "Hardware watchpoint on '{}' should trap the field-access instruction at 0x{:X} (+0x{:X}).",
                    goal.title, obs.insn_rva, obs.offset
                ),
                command: format!(
                    "goals watch promote --goal {} --insn-rva 0x{:X}",
                    goal.id, obs.insn_rva
                ),
                outcome: ReplicationOutcome::Confirmed,
                summary: format!(
                    "Promoted FieldInsn at 0x{:X} (fn 0x{:X}, +0x{:X}, {}B, {} hits); verified on disk EXE.",
                    obs.insn_rva, obs.fn_rva, obs.offset, obs.width, obs.hit_count
                ),
                evidence_refs: vec![format!("watchpoint:fn:0x{:08X}@0x{:X}", obs.fn_rva, obs.insn_rva)],
                suggested_human_test: None,
                attested_by,
        });
        if let Some(attempt) = attempt {
            let _ = record_replication_attempt(&project_dir, attempt);
        }

        // Automatic static `struct_slice` fan-out to surface sibling struct fields!
        let redact = self.workspace.redact();
        let owner_for_slice = if redact { None } else { owner_raw.as_deref() };
        let sibling_fields = self
            .workspace
            .compute_struct_slice(
                owner_for_slice,
                Some(obs.fn_rva),
                base_reg,
                Some(obs.insn_rva),
                48,
            )
            .ok();

        let owner_out = owner_raw.as_deref().map(|o| {
            if redact {
                self.workspace.redact_text(o)
            } else {
                o.to_owned()
            }
        });
        let mut sig_json = serde_json::to_value(&obs.signature).map_err(|e| e.to_string())?;
        if redact {
            if let Some(sig_obj) = sig_json.as_object_mut() {
                for key in ["type_name", "string"] {
                    if sig_obj.get(key).is_some_and(Value::is_string) {
                        sig_obj.insert(key.into(), json!("[redacted]"));
                    }
                }
            }
        }

        Ok(json!({
            "goal_id": goal.id,
            "status": updated_status.as_str(),
            "build": build,
            "redacted": redact,
            "fn_rva": format!("0x{:X}", obs.fn_rva),
            "insn_rva": format!("0x{:X}", obs.insn_rva),
            "offset_bytes": obs.offset,
            "offset_hex": format!("0x{:X}", obs.offset),
            "width": obs.width,
            "value_type": ty_used.as_str(),
            "owner_class": owner_out,
            "hit_count": obs.hit_count,
            "signature": sig_json,
            "verified": verified,
            "observation_file": obs_path.display().to_string(),
            "sibling_fields": sibling_fields,
        }))
    }

    fn ask(&mut self, req: &Value) -> Result<Value, String> {
        if !self.build_verified_on_pipe {
            let st = (self.link)(&json!({ "cmd": "status" }))?;
            let sha = st.get("exe_sha256").and_then(Value::as_str).unwrap_or("");
            if !sha.eq_ignore_ascii_case(self.workspace.build()) {
                return Err(format!(
                    "running game build ({}) does not match project build ({}); open the matching project",
                    if sha.is_empty() { "unknown" } else { sha },
                    self.workspace.build()
                ));
            }
            let session_tag = match (st.get("pid"), st.get("module_base")) {
                (Some(pid), Some(base)) if !pid.is_null() && !base.is_null() => Some(format!(
                    "{}:{}",
                    pid.as_u64()
                        .map_or_else(|| pid.to_string(), |p| p.to_string()),
                    base.as_str()
                        .map_or_else(|| base.to_string(), str::to_owned)
                )),
                _ => None,
            };
            if session_tag != self.session.game_session {
                self.session.recorded.clear();
                self.session.armed_specs.clear();
                self.session.game_session = session_tag;
            }
            self.build_verified_on_pipe = true;
            if req.get("cmd").and_then(Value::as_str) == Some("status") {
                if st.get("ok") == Some(&json!(true)) {
                    return Ok(st);
                }
                return Err(st
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("the game refused the status request")
                    .to_owned());
            }
        }

        let reply = (self.link)(req)?;
        if reply.get("ok") == Some(&json!(true)) {
            Ok(reply)
        } else {
            self.build_verified_on_pipe = false;
            Err(reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("the game refused the live request")
                .to_owned())
        }
    }

    fn record_hits_from_reply(&mut self, r: &Value) {
        let specs: Vec<Option<WatchSpec>> = r
            .get("state")
            .and_then(|s| s.get("specs"))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| self.session.armed_specs.clone());
        let Some(hits) = r.get("hits").and_then(Value::as_array) else {
            return;
        };
        for h in hits {
            let (Some(slot), Some(access)) = (
                h.get("slot")
                    .and_then(Value::as_u64)
                    .and_then(|s| usize::try_from(s).ok()),
                h.get("access")
                    .and_then(|a| serde_json::from_value::<Access>(a.clone()).ok()),
            ) else {
                continue;
            };
            let Some(Some(spec)) = specs.get(slot) else {
                continue;
            };
            let count = h.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
            let path_total: u64 = hits
                .iter()
                .filter(|o| {
                    o.get("slot").and_then(Value::as_u64) == Some(slot as u64)
                        && o.get("access")
                            .and_then(|a| a.get("insn_rva"))
                            .and_then(Value::as_u64)
                            == Some(u64::from(access.insn_rva))
                })
                .filter_map(|o| o.get("count").and_then(Value::as_u64))
                .sum();
            let list = self.session.recorded.entry(access.insn_rva).or_default();
            let fresh = RecordedHit {
                watched_addr: spec.addr,
                watched_len: spec.len,
                kind: spec.kind,
                count: path_total.max(count),
                access,
                session: self.session.game_session.clone(),
            };
            match list
                .iter_mut()
                .find(|e| e.watched_addr == fresh.watched_addr && e.access == fresh.access)
            {
                Some(existing) => existing.count = existing.count.max(fresh.count),
                None => list.push(fresh),
            }
        }
    }

    fn save_session(&self) -> Result<(), String> {
        let dir = ensure_live_dir(self.workspace.project_dir())?;
        let mut bytes = serde_json::to_vec_pretty(&self.session)
            .map_err(|e| format!("serialize watch session: {e}"))?;
        bytes.push(b'\n');
        project::atomic(&dir.join(WATCH_SESSION_FILE), &bytes)
    }
}

fn build_filter_json(params: &WatchScanParams) -> Result<Value, String> {
    let op = params.op.trim().to_ascii_lowercase();
    match op.as_str() {
        "exact" | "increased_by" | "decreased_by" => {
            let v = params
                .value
                .ok_or_else(|| format!("--op {op} requires --value <number>"))?;
            Ok(json!({ "op": op, "value": v }))
        }
        "range" => {
            let (lo, hi) = params
                .range
                .ok_or("--op range requires both --min <n> and --max <n>")?;
            Ok(json!({ "op": "range", "value": [lo, hi] }))
        }
        "any" | "changed" | "unchanged" | "increased" | "decreased" => Ok(json!({ "op": op })),
        other => Err(format!(
            "unknown scan --op '{other}' (expected exact, range, any, changed, unchanged, increased, decreased, increased_by, or decreased_by)"
        )),
    }
}

fn pipe_is_busy(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_PIPE_BUSY)
}

fn open_when_free<T>(
    mut open: impl FnMut() -> std::io::Result<T>,
    gone_wait: Duration,
    busy_wait: Duration,
) -> std::io::Result<T> {
    let started = Instant::now();
    let mut seen_busy = false;
    loop {
        let e = match open() {
            Ok(f) => return Ok(f),
            Err(e) => e,
        };
        let busy = pipe_is_busy(&e);
        seen_busy |= busy;
        let wait = if seen_busy { busy_wait } else { gone_wait };
        if !(busy || e.kind() == ErrorKind::NotFound) || started.elapsed() >= wait {
            return Err(e);
        }
        std::thread::sleep(PIPE_RETRY);
    }
}

/// Default Windows named-pipe transport to `\\.\pipe\<name>`.
pub fn named_pipe_link(name: String) -> LivePipeLink {
    Box::new(move |req: &Value| {
        let path = format!(r"\\.\pipe\{name}");
        let mut f = open_when_free(
            || fs::OpenOptions::new().read(true).write(true).open(&path),
            PIPE_GONE_WAIT,
            PIPE_BUSY_WAIT,
        )
        .map_err(|e| {
            if pipe_is_busy(&e) {
                format!("live link at {path} is busy answering another request ({e}); retry shortly")
            } else {
                format!(
                    "no running game with live link at {path} ({e}); start the game via scripts/live-session.ps1 first"
                )
            }
        })?;
        let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        line.push(b'\n');
        f.write_all(&line).map_err(|e| e.to_string())?;
        let mut reply = String::new();
        BufReader::new(f)
            .read_line(&mut reply)
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&reply).map_err(|e| format!("bad reply from live game pipe: {e}"))
    })
}

fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_live_dir(project_dir: &Path) -> Result<PathBuf, String> {
    let dir = project_dir.join(LIVE_DIR);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir(&dir)
                .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", dir.display())),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!("{} must be a plain local directory", dir.display()));
            }
        }
    }
    Ok(dir)
}

fn validate_plain_filename(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || name.contains(['/', '\\', ':', '\0'])
        || !name.ends_with(".json")
    {
        return Err(format!(
            "invalid observation filename '{name}' (expected plain .json filename inside <project>/live/)"
        ));
    }
    Ok(())
}

fn load_or_init_session(
    project_dir: &Path,
    build: &str,
    pipe_name: &str,
) -> Result<WatchSessionState, String> {
    let rel = Path::new(LIVE_DIR).join(WATCH_SESSION_FILE);
    let abs = project_dir.join(&rel);
    match fs::symlink_metadata(&abs) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(WatchSessionState::new(
                build.to_owned(),
                pipe_name.to_owned(),
            ));
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", rel.display())),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_file() {
                return Err(format!("{} must be a regular local file", rel.display()));
            }
        }
    }
    let file = inventory::open_file(project_dir, &rel)
        .map_err(|e| format!("cannot open {}: {e}", rel.display()))?;
    let mut raw = Vec::new();
    file.take(MAX_SESSION_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read {}: {e}", rel.display()))?;
    if raw.len() as u64 > MAX_SESSION_BYTES {
        return Err(format!("{} exceeds safety size limit", rel.display()));
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(format!(
            "{} starts with a UTF-8 BOM (EF BB BF)",
            rel.display()
        ));
    }
    let mut parsed: WatchSessionState =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid {}: {e}", rel.display()))?;
    if parsed.schema != WATCH_SESSION_SCHEMA {
        return Err(format!(
            "unsupported watch session schema '{}'",
            parsed.schema
        ));
    }
    if parsed.build != build || parsed.pipe_name != pipe_name {
        parsed = WatchSessionState::new(build.to_owned(), pipe_name.to_owned());
    }
    Ok(parsed)
}

fn persist_observation(
    project_dir: &Path,
    filename: &str,
    build: &str,
    obs: &WatchpointObservation,
) -> Result<PathBuf, String> {
    let dir = ensure_live_dir(project_dir)?;
    let path = dir.join(filename);
    let mut batch = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => WatchpointObservationBatch {
            schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
            exe_sha256: build.to_owned(),
            observations: Vec::new(),
        },
        Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_file() {
                return Err(format!("{} must be a regular local file", path.display()));
            }
            let existing = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let parsed: WatchpointObservationBatch = serde_json::from_slice(&existing)
                .map_err(|e| format!("invalid {}: {e}", path.display()))?;
            if parsed.exe_sha256 != build {
                WatchpointObservationBatch {
                    schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
                    exe_sha256: build.to_owned(),
                    observations: Vec::new(),
                }
            } else {
                parsed
            }
        }
    };

    if let Some(slot) = batch
        .observations
        .iter_mut()
        .find(|o| o.id == obs.id && o.insn_rva == obs.insn_rva)
    {
        *slot = obs.clone();
    } else {
        batch.observations.push(obs.clone());
    }
    batch.validate_for(build)?;
    let mut bytes =
        serde_json::to_vec_pretty(&batch).map_err(|e| format!("serialize observations: {e}"))?;
    bytes.push(b'\n');
    project::atomic(&path, &bytes)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        approvals::{judge_catalog, read_replications, JudgementTier},
        goals::{open_or_init_project, save_to_project, GoalStatus, StarterPackId},
        goals_ops::GoalWorkspaceConfig,
    };
    use sledgehammer_index::{
        naming::file_sha256,
        project::{self, IndexOptions},
    };
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    fn build_field_test_workspace() -> (tempfile::TempDir, PathBuf, PathBuf, String, u32, u32) {
        // Function at fn_rva reading/writing multiple sibling fields on RCX:
        //   sub rsp, 0x28                ; 48 83 EC 28
        //   mov eax, [rcx + 0x130]       ; 8B 81 30 01 00 00   (offset +0x130 = health!)
        //   mov edx, [rcx + 0x134]       ; 8B 91 34 01 00 00   (sibling +0x134 = max_health!)
        //   mov [rcx + 0x138], eax       ; 89 81 38 01 00 00   (sibling +0x138 = last_health!)
        //   add rsp, 0x28                ; 48 83 C4 28
        //   ret                          ; C3
        workspace_with_function(&[
            0x48, 0x83, 0xEC, 0x28, 0x8B, 0x81, 0x30, 0x01, 0x00, 0x00, 0x8B, 0x91, 0x34, 0x01,
            0x00, 0x00, 0x89, 0x81, 0x38, 0x01, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ])
    }

    /// A project of a game with one function, its RVA, and the RVA of its second instruction
    /// (the first is `sub rsp, 28h`).
    pub(super) fn workspace_with_function(
        code: &[u8],
    ) -> (tempfile::TempDir, PathBuf, PathBuf, String, u32, u32) {
        let dir = tempdir().unwrap();
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut rdata = Blob::data(rdata_rva, 0x1000);
        let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);

        let mut text = Blob::code(text_rva, 0x1000);
        let fn_rva = text_rva + 0x100;
        let insn_rva = fn_rva + 4;
        text.put(0x100, code);

        let mut pdata = Blob::data(pdata_rva, 0x1000);
        pdata.put_u32(0, fn_rva);
        pdata.put_u32(4, fn_rva + code.len() as u32);
        pdata.put_u32(8, unwind_rva);

        let exe_bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, 12)
            .build_file();
        let build = file_sha256(&exe_bytes);

        let game_root = dir.path().join("game");
        fs::create_dir_all(&game_root).unwrap();
        let exe_path = game_root.join("watch_sample.exe");
        fs::write(&exe_path, &exe_bytes).unwrap();

        let proj_dir = dir.path().join("project");
        project::index(
            &game_root,
            &proj_dir,
            &IndexOptions {
                exe: Some(exe_path.clone()),
                exe_only: true,
                ..IndexOptions::default()
            },
        )
        .unwrap();
        let (mut cat, _) = open_or_init_project(&proj_dir).unwrap();
        cat.add_starter_pack(StarterPackId::RpgStarter);
        save_to_project(&proj_dir, &cat).unwrap();
        (dir, proj_dir, exe_path, build, fn_rva, insn_rva)
    }

    #[test]
    fn resumable_watch_scan_arm_hits_promote_updates_goal_slices_siblings_and_requires_review() {
        let (_tmp, proj, exe, build, fn_rva, insn_rva) = build_field_test_workspace();
        const OBJ: u64 = 0x2_0000_2000;
        let armed: Arc<Mutex<Vec<Value>>> = Arc::default();

        let make_link = |build: String, armed: Arc<Mutex<Vec<Value>>>| -> LivePipeLink {
            Box::new(move |req: &Value| {
                Ok(match req["cmd"].as_str().unwrap_or("") {
                    "status" => json!({
                        "ok": true,
                        "exe_sha256": build,
                        "pid": 7777,
                        "module_base": "0x140000000"
                    }),
                    "scan_first" => json!({ "ok": true, "candidates": 12 }),
                    "scan_next" => json!({ "ok": true, "candidates": 1 }),
                    "candidates" => json!({
                        "ok": true,
                        "candidates": [{ "addr": OBJ + 0x130, "value": 85.0 }]
                    }),
                    "watch" => {
                        *armed.lock().unwrap() =
                            req["specs"].as_array().cloned().unwrap_or_default();
                        json!({ "ok": true, "armed": 1 })
                    }
                    "hits" => json!({
                        "ok": true,
                        "state": {
                            "specs": *armed.lock().unwrap(),
                            "totals": [3],
                            "dropped": 0,
                            "threads": 1,
                            "rearmed": 0,
                            "over_budget": []
                        },
                        "hits": [{
                            "slot": 0,
                            "count": 3,
                            "frames": [insn_rva + 6],
                            "functions": [fn_rva],
                            "old_bits": 100,
                            "last_bits": 85,
                            "access": {
                                "insn_rva": insn_rva,
                                "text": "mov eax,[rcx+130h]",
                                "form": "field",
                                "base": ["rcx", OBJ],
                                "scale": 1,
                                "offset": 0x130,
                                "class": ".?AVPlayerActor@@",
                                "vtable_rva": 0x2_0000
                            }
                        }]
                    }),
                    _ => json!({ "ok": true }),
                })
            })
        };

        // Call 1 (simulating separate CLI invocation): scan_first -> scan_next -> arm -> hits
        {
            let mut cfg = GoalWorkspaceConfig::offline(proj.clone());
            cfg.exe_path = Some(exe.clone());
            let mut ws = GoalWorkspace::open(cfg).unwrap();
            let mut client = WatchClient::open_with_link(
                &mut ws,
                "test-pipe".into(),
                make_link(build.clone(), Arc::clone(&armed)),
            )
            .unwrap();

            let s1 = client
                .scan(&WatchScanParams {
                    value_type: Some(WatchValueType::I32),
                    op: "exact".into(),
                    value: Some(100.0),
                    range: None,
                    tolerance: None,
                })
                .unwrap();
            assert_eq!(s1["candidates"], 12);

            let s2 = client
                .scan(&WatchScanParams {
                    value_type: None,
                    op: "decreased".into(),
                    value: None,
                    range: None,
                    tolerance: None,
                })
                .unwrap();
            assert_eq!(s2["candidates"], 1);

            client.arm(&[OBJ + 0x130], WatchKind::Access, None).unwrap();
            let hits = client.hits().unwrap();
            assert_eq!(hits["hits"].as_array().unwrap().len(), 1);
            assert_eq!(hits["hits"][0]["old"], 100.0);
            assert_eq!(hits["hits"][0]["new"], 85.0);
            // Disarming watchpoints after reading hits must preserve recorded hits for promote!
            client.stop().unwrap();
        }

        // Call 2 (brand-new WatchClient instance resuming `<project>/live/watch-session.json`!): promote!
        {
            let mut cfg = GoalWorkspaceConfig::offline(proj.clone());
            cfg.exe_path = Some(exe.clone());
            let mut ws = GoalWorkspace::open(cfg).unwrap();
            let mut client = WatchClient::open_with_link(
                &mut ws,
                "test-pipe".into(),
                make_link(build.clone(), Arc::clone(&armed)),
            )
            .unwrap();

            let promo = client
                .promote(&WatchPromoteParams {
                    goal_id: "rpg.health_damage".into(),
                    insn_rva,
                    owner_override: None,
                    value_type_override: None,
                    out_filename: None,
                })
                .unwrap();
            assert_eq!(promo["status"], "observed_live", "{promo}");
            assert_eq!(promo["offset_bytes"], 0x130, "{promo}");
            assert_eq!(promo["verified"]["ok"], true, "{promo}");
            assert_eq!(promo["owner_class"], "PlayerActor", "{promo}");

            // Automatic sibling `struct_slice` fan-out must surface +0x134 and +0x138!
            let sibling_offsets: Vec<i64> = promo["sibling_fields"]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["offset"].as_i64())
                .collect();
            assert!(sibling_offsets.contains(&0x130), "{sibling_offsets:?}");
            assert!(sibling_offsets.contains(&0x134), "{sibling_offsets:?}");
            assert!(sibling_offsets.contains(&0x138), "{sibling_offsets:?}");
        }

        // The hit confirms a writer, but the caller chose its role after recording.
        let (cat, _) = open_or_init_project(&proj).unwrap();
        let g = cat.get("rpg.health_damage").unwrap();
        assert_eq!(g.status, GoalStatus::ObservedLive);
        assert_eq!(
            g.candidate.as_ref().unwrap().contract.as_deref(),
            Some("PlayerActor+0x130:u32")
        );
        let reps = read_replications(&proj).unwrap();
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].strategy, ReplicationStrategy::LiveWatchpoint);
        let judged = judge_catalog(&cat, &reps, Some("rpg.health_damage")).unwrap();
        assert_eq!(judged[0].tier, JudgementTier::NeedsHumanJudgement);
        assert!(!judged[0].semantic_road_checked);
        assert!(judged[0]
            .corroboration_roads
            .iter()
            .any(|road| road == "evidence:live_watchpoint"));
    }

    #[test]
    fn refuses_watch_probes_when_engine_pack_hazard_blocks_live_probes() {
        let (_tmp, proj, exe, _build, _fn_rva, _insn_rva) = build_field_test_workspace();
        let mut cfg = GoalWorkspaceConfig::offline(proj);
        cfg.exe_path = Some(exe);
        let mut ws = GoalWorkspace::open(cfg).unwrap();
        ws.set_probes_refused(Some("anti-cheat kernel driver active".into()));

        let err = match WatchClient::open_with_link(
            &mut ws,
            "test-pipe".into(),
            Box::new(|_| panic!("pipe must never be called when hazards refuse probes")),
        ) {
            Ok(_) => panic!("expected hazard refusal"),
            Err(e) => e,
        };
        assert!(err.contains("engine-pack hazard"), "{err}");
    }
}
