//! Tool-run replications: the offline replication strategies as checks the tool runs itself.
//!
//! An agent that logs a replication (`record_replication`) only claims a result, so the
//! judge lists it as an asserted road and never counts it. The functions here run the check
//! on the project and the exact EXE, and write the attempt through
//! [`record_replication_attempt`] with a `tool:<name>@<version>` attestation, so the result
//! counts as the structural road the strategy is. The caller (a model, a person, the
//! Autopilot first pass) only picks the strategy; it never writes the outcome.
//!
//! | Strategy | What the tool checks | How it fails |
//! | --- | --- | --- |
//! | `struct_slice` | the field's offset and width are the ones the slice of its owner (the writer function and the owner class's virtual methods) finds | no access at that offset, a different width, or another field overlapping it |
//! | `orthogonal_signature` | at least two signature families of different kinds each resolve uniquely on this build and land on the candidate | a signature is not unique, resolves elsewhere, crosses over from another function, or only one family exists (inconclusive) |
//! | `rival_elimination` | each rival (listed by the caller, named in an open approval request, or found sharing a caller, callee, string or global) lacks an anchor the goal states, checked on the index | a rival has every anchor the candidate has, or no rival can be found (inconclusive) |
//! | `ghidra_pcode` | runs `decompile` where a cached Ghidra toolchain exists | reports "not available" and records nothing without one |
//!
//! A strategy that cannot run on this goal (a struct slice of a function goal, P-Code with no
//! toolchain) records nothing and says why.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_index::{
    cfg,
    flow::{self, Limits},
    locator_review::check_reach,
};
use sledgehammer_scan::{sig::Signature, PeImage, Rva, TargetKind};

use super::{parse_rva_value, GoalWorkspace};
use crate::approvals::{
    judge_goal, load_approval_queue, read_replications, record_replication_attempt,
    NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
};
use crate::attest::{tool_names, Attestation};
use crate::goals::{EvidenceStance, Goal, GoalCandidate};

/// Most rivals one rival-elimination run checks.
const MAX_RIVALS: usize = 8;
/// Most anchors one rival-elimination run compares.
const MAX_ANCHORS: usize = 64;
/// Minimum caller fan-in for a stringless function to be treated as a ubiquitous
/// runtime/CRT utility hub and skipped during automatic rival discovery.
const UBIQUITOUS_HUB_MIN_CALLERS: usize = 256;
/// Longest summary the tools write (the record allows 600).
const SUMMARY_CHARS: usize = 580;

/// What a tool-run replication did, as the MCP tool and the first pass report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplicationReport {
    /// The strategy asked for.
    pub strategy: ReplicationStrategy,
    /// The goal checked.
    pub goal_id: String,
    /// `true` when the tool ran the check and wrote an attempt; `false` for "not available".
    pub recorded: bool,
    /// The outcome the tool recorded (`None` when nothing was recorded).
    pub outcome: Option<ReplicationOutcome>,
    /// What was checked and what it showed, or why the strategy is not available.
    pub summary: String,
    /// What the tool looked at (`fn:0x...`, `field:0x...`, `signature:...`).
    pub evidence_refs: Vec<String>,
    /// The recorded attempt's ID.
    pub attempt_id: Option<String>,
    /// Who attests the attempt (`tool:<name>@<version>`).
    pub attested_by: Option<String>,
}

/// What one check found, before it is recorded.
struct Finding {
    outcome: ReplicationOutcome,
    hypothesis: String,
    command: String,
    summary: String,
    refs: Vec<String>,
    human_test: Option<String>,
}

/// The result of trying a check.
enum Checked {
    Found(Finding),
    NotAvailable(String),
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

/// One anchor of a goal: something the candidate function has that a rival must also have.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Anchor {
    Str(String),
    Caller(u32),
    Callee(u32),
    Global(u32),
}

/// Everything the index says about one function's surroundings.
#[derive(Debug, Default)]
struct Profile {
    strings: BTreeSet<String>,
    callers: BTreeSet<u32>,
    callees: BTreeSet<u32>,
    globals: BTreeSet<u32>,
}

impl Profile {
    fn has(&self, anchor: &Anchor) -> bool {
        match anchor {
            Anchor::Str(s) => self.strings.contains(s),
            Anchor::Caller(r) => self.callers.contains(r),
            Anchor::Callee(r) => self.callees.contains(r),
            Anchor::Global(r) => self.globals.contains(r),
        }
    }

    fn anchors(&self) -> Vec<Anchor> {
        self.strings
            .iter()
            .cloned()
            .map(Anchor::Str)
            .chain(self.callees.iter().copied().map(Anchor::Callee))
            .chain(self.globals.iter().copied().map(Anchor::Global))
            .chain(self.callers.iter().copied().map(Anchor::Caller))
            .collect()
    }
}

impl GoalWorkspace {
    /// Runs one offline replication strategy on `goal_id` against the project and the exact
    /// EXE, and records the attempt attested `tool:<name>@<version>`.
    ///
    /// `rivals` adds function RVAs to check for [`ReplicationStrategy::RivalElimination`]
    /// (the tool also reads the goal's open approval requests and finds rivals in the index).
    /// A strategy that cannot run on this goal records nothing and says why in the report.
    ///
    /// # Errors
    /// Fails closed when `--exe` was not given, the goal is unknown or has no candidate RVA,
    /// the strategy is not one a tool runs offline (the live strategies and `custom_probe`),
    /// or the attempt cannot be written.
    pub fn run_replication(
        &mut self,
        goal_id: &str,
        strategy: ReplicationStrategy,
        rivals: &[u32],
    ) -> Result<ReplicationReport, String> {
        self.reload_goals()?;
        if self.exe_bytes.is_none() {
            return Err(
                "run_replication requires --exe <game.exe> matching the project build".into(),
            );
        }
        let goal = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
            .clone();
        let cand = goal
            .candidate
            .clone()
            .ok_or_else(|| format!("goal '{goal_id}' has no candidate attached yet"))?;
        let rva = cand
            .rva
            .ok_or_else(|| format!("goal '{goal_id}' candidate has no RVA/offset yet"))?;

        let (name, checked) = match strategy {
            ReplicationStrategy::StructSlice => (
                tool_names::REPLICATE_STRUCT_SLICE,
                self.check_struct_slice(&goal, &cand, rva),
            ),
            ReplicationStrategy::OrthogonalSignature => (
                tool_names::REPLICATE_SIGNATURES,
                self.check_orthogonal_signature(&goal, &cand, rva)?,
            ),
            ReplicationStrategy::RivalElimination => (
                tool_names::REPLICATE_RIVALS,
                self.check_rivals(&goal, &cand, rivals),
            ),
            ReplicationStrategy::GhidraPcode => return self.replicate_pcode(&goal, &cand, rva),
            other => {
                return Err(format!(
                    "strategy '{}' is not run by a tool offline (tool-run strategies: struct_slice, orthogonal_signature, rival_elimination, ghidra_pcode)",
                    other.as_str()
                ))
            }
        };
        match checked {
            Checked::NotAvailable(why) => Ok(not_available(&goal.id, strategy, why)),
            Checked::Found(f) => {
                let attested_by = Attestation::tool(name, env!("CARGO_PKG_VERSION"))?;
                let attempt = record_replication_attempt(
                    &self.project_dir,
                    NewReplicationAttempt {
                        goal_id: goal.id.clone(),
                        strategy,
                        hypothesis: f.hypothesis,
                        command: f.command,
                        outcome: f.outcome,
                        summary: clip(&f.summary, SUMMARY_CHARS),
                        evidence_refs: f.refs.clone(),
                        suggested_human_test: f.human_test,
                        attested_by,
                    },
                )?;
                Ok(ReplicationReport {
                    strategy,
                    goal_id: goal.id,
                    recorded: true,
                    outcome: Some(attempt.outcome),
                    summary: attempt.summary,
                    evidence_refs: f.refs,
                    attempt_id: Some(attempt.id),
                    attested_by: Some(attempt.recorded_by),
                })
            }
        }
    }

    /// The MCP tool `run_replication`: `goal_id`, `strategy` and optional `rivals`
    /// (`[{ "rva": "0x..." }]`). Returns the report and the goal's judgement after it.
    ///
    /// # Errors
    /// Same as [`Self::run_replication`], and for malformed arguments: a rival must be an
    /// object with exactly one key, `rva`, so every address the tool reads sits where the
    /// Autopilot fence looks for one.
    pub fn run_replication_tool(&mut self, args: &Value) -> Result<Value, String> {
        const RIVAL_SHAPE: &str = "rivals entries must be { \"rva\": \"0x...\" } objects";
        let goal_id = super::str_arg(args, "goal_id")?.to_owned();
        let strategy = ReplicationStrategy::parse(super::str_arg(args, "strategy")?)?;
        let mut rivals = Vec::new();
        match args.get("rivals") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let entry = item
                        .as_object()
                        .filter(|o| o.len() == 1)
                        .and_then(|o| o.get("rva"))
                        .ok_or(RIVAL_SHAPE)?;
                    rivals.push(parse_rva_value(entry).ok_or(RIVAL_SHAPE)?);
                }
            }
            Some(_) => return Err("rivals must be an array of { \"rva\": \"0x...\" }".into()),
        }
        let report = self.run_replication(&goal_id, strategy, &rivals)?;
        let replications = read_replications(&self.project_dir)?;
        let judgement = self
            .catalog
            .get(&goal_id)
            .map(|g| judge_goal(&self.catalog, g, &replications));
        Ok(json!({
            "report": report,
            "judgement": judgement.map(|j| json!({
                "tier": j.tier,
                "corroboration_roads": j.corroboration_roads,
                "asserted_roads": j.asserted_roads,
                "semantic_road_checked": j.semantic_road_checked,
                "blockers": j.blockers,
            })),
        }))
    }

    /// The function a goal's candidate belongs to: the candidate itself for a function goal,
    /// or the owning/accessor function (`fn_rva`) for a field, data, or vtable goal.
    fn subject_function(cand: &GoalCandidate, rva: u32) -> Option<u32> {
        match cand.kind {
            TargetKind::Function => Some(rva),
            TargetKind::FieldOffset | TargetKind::Data | TargetKind::Vtable => cand.fn_rva,
        }
    }

    fn replicate_pcode(
        &mut self,
        goal: &Goal,
        cand: &GoalCandidate,
        rva: u32,
    ) -> Result<ReplicationReport, String> {
        let strategy = ReplicationStrategy::GhidraPcode;
        let Some(target_fn) = Self::subject_function(cand, rva) else {
            return Ok(not_available(
                &goal.id,
                strategy,
                format!(
                    "P-Code applies to function goals or candidates with an owning fn_rva; this goal is a {} with no fn_rva",
                    cand.kind.as_str()
                ),
            ));
        };
        if let Err(why) =
            sledgehammer_index::ghidra::resolve_ready_toolchain(self.tools_dir.as_deref())
        {
            return Ok(not_available(
                &goal.id,
                strategy,
                format!("no cached Ghidra toolchain, so P-Code is not available: {why}"),
            ));
        }
        let before = read_replications(&self.project_dir)?.len();
        self.decompile_target(&json!({ "rva": format!("0x{target_fn:X}"), "goal_id": goal.id }))?;
        let attempt = read_replications(&self.project_dir)?
            .into_iter()
            .skip(before)
            .rev()
            .find(|r| r.goal_id == goal.id && r.strategy == strategy);
        Ok(match attempt {
            Some(a) => ReplicationReport {
                strategy,
                goal_id: goal.id.clone(),
                recorded: true,
                outcome: Some(a.outcome),
                summary: a.summary,
                evidence_refs: a.evidence_refs,
                attempt_id: Some(a.id),
                attested_by: Some(a.recorded_by),
            },
            None => not_available(
                &goal.id,
                strategy,
                "the decompile did not produce a usable receipt (status was not ok), so nothing was recorded".into(),
            ),
        })
    }

    // ---- struct slice ----

    fn check_struct_slice(&self, goal: &Goal, cand: &GoalCandidate, offset: u32) -> Checked {
        if cand.kind != TargetKind::FieldOffset {
            return Checked::NotAvailable(format!(
                "a struct slice checks a field offset; this goal is a {}",
                cand.kind.as_str()
            ));
        }
        let owner = cand.field_spec.as_ref().map(|s| s.owner.as_str());
        if owner.is_none() && cand.fn_rva.is_none() {
            return Checked::NotAvailable(
                "the field candidate names neither an owner class nor a writer function to slice"
                    .into(),
            );
        }
        let expected = cand.field_spec.as_ref().map(|s| s.value_type.size());
        let slice = match self.compute_struct_slice(owner, cand.fn_rva, None, None, 200) {
            Ok(v) => v,
            Err(e) => return Checked::NotAvailable(format!("the struct slice failed: {e}")),
        };
        let analyzed = slice["analyzed_functions"].as_u64().unwrap_or(0);
        let rows: Vec<&Value> = slice["fields"]
            .as_array()
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let direct = |row: &&Value| row["deref_path"].as_array().is_some_and(Vec::is_empty);
        let off = i64::from(offset);
        let hex = format!("0x{offset:X}");
        let mut refs = vec![format!("field:{hex}")];
        if let Some(f) = cand.fn_rva {
            refs.push(format!("fn:0x{f:08X}"));
        }
        let finding = |outcome, summary: String, refs: Vec<String>| {
            Checked::Found(Finding {
                outcome,
                hypothesis: format!(
                    "Field {hex} of the owner should be accessed at one consistent width by the writer and readers a static struct slice finds."
                ),
                command: format!("run_replication --goal {} --strategy struct_slice", goal.id),
                summary,
                refs,
                human_test: (outcome != ReplicationOutcome::Confirmed).then(|| {
                    format!(
                        "Break on a write of field {hex} in a live session and read the width of the instruction that writes it."
                    )
                }),
            })
        };

        let at: Vec<&Value> = rows
            .iter()
            .filter(|r| direct(r) && r["offset"].as_i64() == Some(off))
            .copied()
            .collect();
        let mut widths: BTreeSet<u64> = BTreeSet::new();
        let mut accesses: BTreeSet<String> = BTreeSet::new();
        let mut sites: Vec<String> = Vec::new();
        for r in &at {
            widths.extend(
                r["widths"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_u64),
            );
            accesses.extend(
                r["accesses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|a| a.as_str().map(str::to_owned)),
            );
            sites.extend(
                r["sites"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(str::to_owned)),
            );
        }
        let code_access: BTreeSet<&String> = accesses
            .iter()
            .filter(|a| !matches!(a.as_str(), "reflection_unverified" | "address"))
            .collect();

        if at.is_empty() {
            if analyzed == 0 && rows.is_empty() {
                return finding(
                    ReplicationOutcome::Inconclusive,
                    format!("The slice decoded no function (analysed 0), so it shows nothing about field {hex}."),
                    refs,
                );
            }
            // A function the slicer could not follow completely (a call it does not
            // enter) may hide the access, so absence proves nothing there.
            if let Some(why) = self.slice_incomplete(cand) {
                return finding(
                    ReplicationOutcome::Inconclusive,
                    format!("The slice shows no access at field {hex}, but it is incomplete ({why}), so that proves nothing."),
                    refs,
                );
            }
            let others: Vec<String> = rows
                .iter()
                .filter_map(|r| r["offset_hex"].as_str().map(str::to_owned))
                .take(6)
                .collect();
            return finding(
                ReplicationOutcome::Failed,
                format!(
                    "The slice ({analyzed} function(s)) shows no access at field {hex}; the fields it found are at {}.",
                    if others.is_empty() { "none".to_owned() } else { others.join(", ") }
                ),
                refs,
            );
        }
        if code_access.is_empty() {
            return finding(
                ReplicationOutcome::Inconclusive,
                format!("Only reflection data names field {hex}; no instruction in the slice accesses it."),
                refs,
            );
        }
        let width_ok = match expected {
            Some(w) => widths.len() == 1 && widths.contains(&w),
            None => widths.len() == 1,
        };
        if !width_ok {
            return finding(
                ReplicationOutcome::Failed,
                format!(
                    "The slice accesses field {hex} at width(s) {:?}, not the expected {}.",
                    widths,
                    expected.map_or("single width".to_owned(), |w| w.to_string())
                ),
                {
                    refs.extend(sites.iter().take(8).cloned());
                    refs
                },
            );
        }
        let width = widths.iter().next().copied().unwrap_or(0);
        let overlap = rows.iter().filter(|r| direct(r)).find_map(|r| {
            let o = r["offset"].as_i64()?;
            let w = r["widths"]
                .as_array()?
                .iter()
                .filter_map(Value::as_u64)
                .max()?;
            let w = i64::try_from(w).ok()?;
            let mine = i64::try_from(width).ok()?;
            (o != off && o < off + mine && off < o + w).then_some((o, w))
        });
        if let Some((o, w)) = overlap {
            refs.extend(sites.iter().take(8).cloned());
            return finding(
                ReplicationOutcome::Failed,
                format!(
                    "The slice puts another field at +0x{o:X} (width {w}) overlapping field {hex} (width {width}): a different layout."
                ),
                refs,
            );
        }

        refs.extend(sites.iter().take(8).cloned());
        let accesses: Vec<&str> = code_access.iter().map(|s| s.as_str()).collect();
        finding(
            ReplicationOutcome::Confirmed,
            format!(
                "The slice ({analyzed} function(s)) accesses field {hex} at width {width} ({}) at {} site(s) and finds no overlapping field.",
                accesses.join(", "),
                sites.len()
            ),
            refs,
        )
    }

    /// Why the slice of the candidate's writer function may miss accesses, if it may.
    fn slice_incomplete(&self, cand: &GoalCandidate) -> Option<String> {
        let Some(f) = cand.fn_rva else {
            return Some("only the owner's virtual methods were sliced".to_owned());
        };
        let img = self
            .exe_bytes
            .as_deref()
            .and_then(|b| PeImage::from_file_bytes(b).ok())?;
        let graph = cfg::from_image(&img, Rva(f)).ok()?;
        let report = flow::analyze(
            &graph,
            [Some(0), Some(1), Some(2), Some(3)],
            Limits::default(),
        );
        if report.issues.is_empty() {
            None
        } else {
            Some(format!(
                "the flow analysis of 0x{f:X} reports {}",
                report
                    .issues
                    .iter()
                    .map(|i| format!("{i:?}").to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
    }

    // ---- orthogonal signature ----

    fn check_orthogonal_signature(
        &self,
        goal: &Goal,
        cand: &GoalCandidate,
        target: u32,
    ) -> Result<Checked, String> {
        if cand.signatures.is_empty() {
            return Ok(Checked::NotAvailable(
                "the candidate has no signatures to check; synthesize some first (goals auto-sig)"
                    .into(),
            ));
        }
        let bytes = self
            .exe_bytes
            .as_deref()
            .ok_or("run_replication requires --exe <game.exe> matching the project build")?;
        let img = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
        let mut landed: BTreeSet<&'static str> = BTreeSet::new();
        let mut problems: Vec<String> = Vec::new();
        let mut refs = vec![format!("fn:0x{target:08X}")];
        for (idx, sig) in cand.signatures.iter().enumerate() {
            let family = signature_family(sig);
            refs.push(format!("signature:{family}#{idx}"));
            match sig.resolve(&img) {
                Ok(r) if r.0 == target => match check_reach(&img, sig) {
                    Ok(()) => {
                        landed.insert(family);
                    }
                    Err(e) => problems.push(format!("signature #{idx} ({family}): {e}")),
                },
                Ok(r) => problems.push(format!(
                    "signature #{idx} ({family}) lands on 0x{:X}, not 0x{target:X}",
                    r.0
                )),
                Err(e) => problems.push(format!(
                    "signature #{idx} ({family}) does not verify uniquely: {e}"
                )),
            }
        }
        let (outcome, summary) = if !problems.is_empty() {
            (
                ReplicationOutcome::Failed,
                format!("{}.", problems.join("; ")),
            )
        } else if landed.len() >= 2 {
            (
                ReplicationOutcome::Confirmed,
                format!(
                    "{} signature families ({}) each verify uniquely on this build and land on 0x{target:X}.",
                    landed.len(),
                    landed.iter().copied().collect::<Vec<_>>().join(", ")
                ),
            )
        } else {
            (
                ReplicationOutcome::Inconclusive,
                format!(
                    "Every signature lands on 0x{target:X} but they are all of one family ({}); a second family of a different kind is needed.",
                    landed.iter().copied().collect::<Vec<_>>().join(", ")
                ),
            )
        };
        Ok(Checked::Found(Finding {
            outcome,
            hypothesis: format!(
                "A second signature family of a different kind should verify uniquely on this build and land on 0x{target:X}."
            ),
            command: format!(
                "run_replication --goal {} --strategy orthogonal_signature",
                goal.id
            ),
            summary,
            refs,
            human_test: (outcome != ReplicationOutcome::Confirmed).then(|| {
                format!(
                    "Run goals auto-sig for {} to add a string or vtable signature, then verify it on this build.",
                    goal.id
                )
            }),
        }))
    }

    // ---- rival elimination ----

    fn profile(&self, f: u32, strings_by_fn: &BTreeMap<u32, BTreeSet<usize>>) -> Profile {
        let set = |m: &BTreeMap<u32, Vec<u32>>| -> BTreeSet<u32> {
            m.get(&f).into_iter().flatten().copied().collect()
        };
        Profile {
            strings: strings_by_fn
                .get(&f)
                .into_iter()
                .flatten()
                .map(|&i| self.index.harvest.catalog.strings[i].text.clone())
                .collect(),
            callers: set(&self.callers_by_rva),
            callees: set(&self.callees_by_rva),
            globals: set(&self.globals_read_by_rva)
                .union(&set(&self.globals_written_by_rva))
                .copied()
                .collect(),
        }
    }

    fn describe_anchor(&self, a: &Anchor) -> String {
        match a {
            Anchor::Str(_) if self.redact => "a string anchor".to_owned(),
            Anchor::Str(s) => format!("string \"{}\"", clip(s, 40)),
            Anchor::Caller(r) => format!("caller 0x{r:X}"),
            Anchor::Callee(r) => format!("callee 0x{r:X}"),
            Anchor::Global(r) => format!("global 0x{r:X}"),
        }
    }

    /// The anchors the goal states, kept only when the index confirms the candidate has
    /// them: strings of its signatures and the `fn:` / `global:` references of its evidence.
    fn stated_anchors(goal: &Goal, cand: &GoalCandidate, subject: u32, p: &Profile) -> Vec<Anchor> {
        let mut out: BTreeSet<Anchor> = BTreeSet::new();
        for sig in &cand.signatures {
            let string = serde_json::to_value(sig)
                .ok()
                .and_then(|v| v.get("string").and_then(Value::as_str).map(str::to_owned));
            if let Some(s) = string {
                if p.strings.contains(&s) {
                    out.insert(Anchor::Str(s));
                }
            }
        }
        for ev in goal
            .evidence
            .iter()
            .filter(|e| !e.stale && e.stance == EvidenceStance::Supporting)
        {
            let Some((kind, rest)) = ev.source_ref.split_once(':') else {
                continue;
            };
            let Some(rva) = rest
                .strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
            else {
                continue;
            };
            match kind {
                "fn" if rva != subject => {
                    if p.callers.contains(&rva) {
                        out.insert(Anchor::Caller(rva));
                    }
                    if p.callees.contains(&rva) {
                        out.insert(Anchor::Callee(rva));
                    }
                }
                "global" if p.globals.contains(&rva) => {
                    out.insert(Anchor::Global(rva));
                }
                _ => {}
            }
        }
        out.into_iter().collect()
    }

    fn check_rivals(&self, goal: &Goal, cand: &GoalCandidate, listed: &[u32]) -> Checked {
        let rva = cand.rva.unwrap_or(0);
        let Some(subject) = Self::subject_function(cand, rva) else {
            return Checked::NotAvailable(format!(
                "rival elimination compares functions; this goal is a {} with no owning function",
                cand.kind.as_str()
            ));
        };
        let mut strings_by_fn: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
        for (i, s) in self.index.harvest.catalog.strings.iter().enumerate() {
            for u in &s.uses {
                if let Some(f) = u.function {
                    strings_by_fn.entry(f.0).or_default().insert(i);
                }
            }
        }
        if !self.index.functions.contains_key(&Rva(subject)) {
            return Checked::Found(Finding {
                outcome: ReplicationOutcome::Inconclusive,
                hypothesis: format!(
                    "Rivals of 0x{subject:X} should each lack an anchor the goal states."
                ),
                command: format!(
                    "run_replication --goal {} --strategy rival_elimination",
                    goal.id
                ),
                summary: format!(
                    "The index has no function at 0x{subject:X}, so its anchors cannot be read."
                ),
                refs: vec![format!("fn:0x{subject:08X}")],
                human_test: None,
            });
        }
        let mine = self.profile(subject, &strings_by_fn);
        let stated = Self::stated_anchors(goal, cand, subject, &mine);
        let (mut anchors, basis) = if stated.is_empty() {
            (mine.anchors(), "its measured strings, callers, callees and globals (the goal states no checkable anchor)")
        } else {
            (stated, "the anchors the goal states")
        };
        anchors.truncate(MAX_ANCHORS);

        // Rivals: the caller's, the goal's open approval requests, then functions that
        // share a caller, callee, string or global with the subject.
        let mut rivals: Vec<u32> = Vec::new();
        let add = |r: u32, rivals: &mut Vec<u32>| {
            if r != subject && !rivals.contains(&r) && rivals.len() < MAX_RIVALS {
                rivals.push(r);
            }
        };
        for &r in listed {
            add(r, &mut rivals);
        }
        if cand.kind == TargetKind::Function {
            if let Ok(queue) = load_approval_queue(&self.project_dir) {
                for req in queue
                    .pending_clear
                    .iter()
                    .chain(&queue.pending_needs_decision)
                    .filter(|r| r.goal_id == goal.id)
                {
                    for opt in &req.rival_options {
                        add(opt.rva, &mut rivals);
                    }
                }
            }
        }
        let mut shared: BTreeMap<u32, usize> = BTreeMap::new();
        let mut bump = |f: u32| {
            if f != subject {
                *shared.entry(f).or_default() += 1;
            }
        };
        for (f, set) in &strings_by_fn {
            if set.iter().any(|i| {
                mine.strings
                    .contains(&self.index.harvest.catalog.strings[*i].text)
            }) {
                bump(*f);
            }
        }
        for c in &mine.callers {
            self.callees_by_rva
                .get(c)
                .into_iter()
                .flatten()
                .for_each(|&f| bump(f));
        }
        for c in &mine.callees {
            self.callers_by_rva
                .get(c)
                .into_iter()
                .flatten()
                .for_each(|&f| bump(f));
        }
        for g in &mine.globals {
            for map in [&self.globals_read_by_rva, &self.globals_written_by_rva] {
                for (f, gs) in map {
                    if gs.contains(g) {
                        bump(*f);
                    }
                }
            }
        }
        let is_auto_rival_noise = |f: u32| -> bool {
            if self.library_labels.contains_key(&f) {
                return true;
            }
            if strings_by_fn.get(&f).is_some_and(|s| !s.is_empty()) {
                return false;
            }
            let fan_in = self.callers_by_rva.get(&f).map_or(0, Vec::len);
            fan_in >= UBIQUITOUS_HUB_MIN_CALLERS
                && fan_in >= mine.callers.len().max(1).saturating_mul(2)
        };
        let mut ranked: Vec<(u32, usize)> = shared.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (f, _) in ranked {
            if is_auto_rival_noise(f) {
                continue;
            }
            add(f, &mut rivals);
        }

        let hypothesis = format!(
            "Each rival of 0x{subject:X} should lack an anchor the goal states; a rival with every anchor matches as well as the candidate."
        );
        let command = format!(
            "run_replication --goal {} --strategy rival_elimination",
            goal.id
        );
        let mut refs = vec![format!("fn:0x{subject:08X}")];
        refs.extend(rivals.iter().map(|r| format!("fn:0x{r:08X}")));
        let inconclusive = |why: String, refs: Vec<String>| {
            Checked::Found(Finding {
                outcome: ReplicationOutcome::Inconclusive,
                hypothesis: hypothesis.clone(),
                command: command.clone(),
                summary: why,
                refs,
                human_test: Some(format!(
                    "Name the competing candidate for {} and run rival elimination with its RVA.",
                    goal.id
                )),
            })
        };
        if anchors.is_empty() {
            return inconclusive(
                format!("0x{subject:X} has no strings, callers, callees or globals in the index to tell it from a rival."),
                refs,
            );
        }
        if rivals.is_empty() {
            return inconclusive(
                format!(
                    "No rival was listed, and none shares a caller, callee, string or global with 0x{subject:X}; nothing to rule out."
                ),
                refs,
            );
        }

        let mut ruled_out: Vec<String> = Vec::new();
        let mut matching: Vec<String> = Vec::new();
        for &r in &rivals {
            let theirs = self.profile(r, &strings_by_fn);
            let missing: Vec<&Anchor> = anchors.iter().filter(|a| !theirs.has(a)).collect();
            if missing.is_empty() {
                matching.push(format!("0x{r:X}"));
            } else {
                ruled_out.push(format!(
                    "0x{r:X} lacks {}",
                    self.describe_anchor(missing[0])
                ));
            }
        }
        let (outcome, summary) = if matching.is_empty() {
            (
                ReplicationOutcome::Confirmed,
                format!(
                    "Checked {} rival(s) against {} anchor(s) ({basis}); each lacks one the candidate has: {}.",
                    rivals.len(),
                    anchors.len(),
                    ruled_out.join("; ")
                ),
            )
        } else {
            (
                ReplicationOutcome::Failed,
                format!(
                    "Rival(s) {} have every one of the {} anchor(s) ({basis}) that 0x{subject:X} has, so they match as well as the candidate.{}",
                    matching.join(", "),
                    anchors.len(),
                    if ruled_out.is_empty() {
                        String::new()
                    } else {
                        format!(" Ruled out: {}.", ruled_out.join("; "))
                    }
                ),
            )
        };
        Checked::Found(Finding {
            outcome,
            hypothesis,
            command,
            summary,
            refs,
            human_test: (outcome != ReplicationOutcome::Confirmed).then(|| {
                format!(
                    "Compare 0x{subject:X} with {} in a live session and see which one the goal's behaviour reaches.",
                    matching.first().cloned().unwrap_or_else(|| "its rival".to_owned())
                )
            }),
        })
    }
}

fn signature_family(sig: &Signature) -> &'static str {
    match sig {
        Signature::Pattern { .. } => "pattern",
        Signature::StringRef { .. } => "string_ref",
        Signature::VtableSlot { .. } => "vtable_slot",
        Signature::FieldDisp { .. } => "field_disp",
        Signature::FieldInsn { .. } => "field_insn",
        Signature::RegisteredName { .. } => "registered_name",
    }
}

fn not_available(goal_id: &str, strategy: ReplicationStrategy, why: String) -> ReplicationReport {
    ReplicationReport {
        strategy,
        goal_id: goal_id.to_owned(),
        recorded: false,
        outcome: None,
        summary: format!("not available: {why}"),
        evidence_refs: Vec::new(),
        attempt_id: None,
        attested_by: None,
    }
}
