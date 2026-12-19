//! CLI handlers for `sledgehammer-discover goals <judge|replication-log|approval-request|approvals|approval-decide>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use serde_json::json;
use sledgehammer_discover::{
    approvals::{
        batch_approve_clear, decide_approval_request, judge_catalog, load_approval_queue,
        read_replications, record_replication_attempt, submit_approval_request, wait_for_decisions,
        ApprovalDecision, ApprovalRequest, ApprovalRequestKind, NewReplicationAttempt,
        ReplicationOutcome, ReplicationStrategy, RivalOption, SubmitApprovalOutcome,
        SubmitApprovalRequest,
    },
    attest::{describe, parse_untrusted, Attestation, CLI_DEFAULT_PERSON},
    goals::open_or_init_project,
    naming::file_sha256,
};
use sledgehammer_scan::PeImage;

/// The line under a request that the Autopilot's model approved: who, the tier, the run,
/// whether it waits for the owner, and its flags.
fn model_line(req: &ApprovalRequest) -> Option<String> {
    let a = req.model_approval.as_ref()?;
    let flags = if a.flags.is_empty() {
        "none".to_owned()
    } else {
        a.flags
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    Some(format!(
        "      model approval by {} ({} tier, run {}{}); flags: {flags}",
        a.decided_by,
        a.tier,
        a.run_id,
        if a.waits_for_owner {
            ", waits for your batch"
        } else {
            ""
        }
    ))
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn parse_rva_str(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex RVA '{raw}'"))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid RVA '{raw}'"))
    }
}

/// Parses `--rival <0xRVA:label:summary>` into a [`RivalOption`].
fn parse_rival_arg(raw: &str) -> Result<RivalOption, String> {
    let mut parts = raw.splitn(3, ':');
    let rva_str = parts
        .next()
        .ok_or("invalid --rival (expected <0xRVA>:<label>:<summary>)")?;
    let label = parts
        .next()
        .ok_or("invalid --rival (expected <0xRVA>:<label>:<summary>)")?;
    let summary = parts
        .next()
        .ok_or("invalid --rival (expected <0xRVA>:<label>:<summary>)")?;
    Ok(RivalOption {
        rva: parse_rva_str(rva_str)?,
        label: label.trim().to_owned(),
        summary: summary.trim().to_owned(),
    })
}

pub(crate) fn run_goals_judge(rest: &[String]) -> Result<ExitCode, String> {
    let mut project_dir: Option<PathBuf> = None;
    let mut goal_id: Option<String> = None;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals judge: --project needs a directory path")?,
                ));
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(
                    rest.get(i)
                        .ok_or("goals judge: --goal needs a goal ID")?
                        .clone(),
                );
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals judge: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals judge: requires --project <dir>")?;
    let (catalog, _) = open_or_init_project(&project_dir)?;
    let replications = read_replications(&project_dir)?;
    let judgements = judge_catalog(&catalog, &replications, goal_id.as_deref())?;

    if json_flag {
        let mut by_tier = std::collections::BTreeMap::<&str, usize>::new();
        for j in &judgements {
            *by_tier.entry(j.tier.as_str()).or_default() += 1;
        }
        print_json(&json!({
            "build": catalog.build,
            "evaluated": judgements.len(),
            "by_tier": by_tier,
            "judgements": judgements,
        }))?;
    } else {
        println!(
            "judge: evaluated {} open goal(s) on build {}",
            judgements.len(),
            &catalog.build[..12.min(catalog.build.len())]
        );
        for j in &judgements {
            let rva = j
                .candidate_rva
                .map_or_else(|| "none".to_owned(), |r| format!("0x{r:X}"));
            println!(
                "  [{:<21}] {:<28} rva={:<10} roads={} asserted={} reps={}{}",
                j.tier.as_str(),
                j.goal_id,
                rva,
                j.corroboration_roads.len(),
                j.asserted_roads.len(),
                j.replications_logged,
                if j.semantic_road_checked {
                    ""
                } else {
                    "  (meaning only claimed)"
                },
            );
            for b in &j.blockers {
                println!("      blocker: {b}");
            }
            if let Some(first_rep) = j.suggested_replications.first() {
                println!(
                    "      next replication ({}): {}",
                    first_rep.strategy.as_str(),
                    first_rep.command_hint
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_goals_replication_log(rest: &[String]) -> Result<ExitCode, String> {
    let mut project_dir: Option<PathBuf> = None;
    let mut goal_id: Option<String> = None;
    let mut strategy: Option<ReplicationStrategy> = None;
    let mut hypothesis: Option<String> = None;
    let mut command: Option<String> = None;
    let mut outcome: Option<ReplicationOutcome> = None;
    let mut summary: Option<String> = None;
    let mut evidence_refs: Vec<String> = Vec::new();
    let mut suggested_human_test: Option<String> = None;
    // A logged attempt is the caller's claim: `person:cli` unless `--by` names someone else.
    let mut attested_by = Attestation::person(CLI_DEFAULT_PERSON)?;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals replication-log: --project needs a directory path")?,
                ));
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(
                    rest.get(i)
                        .ok_or("goals replication-log: --goal needs a goal ID")?
                        .clone(),
                );
            }
            "--strategy" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals replication-log: --strategy needs a strategy name")?;
                strategy = Some(ReplicationStrategy::parse(raw)?);
            }
            "--hypothesis" => {
                i += 1;
                hypothesis = Some(
                    rest.get(i)
                        .ok_or("goals replication-log: --hypothesis needs text")?
                        .clone(),
                );
            }
            "--command" => {
                i += 1;
                command = Some(
                    rest.get(i)
                        .ok_or("goals replication-log: --command needs text")?
                        .clone(),
                );
            }
            "--outcome" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals replication-log: --outcome needs an outcome")?;
                outcome = Some(ReplicationOutcome::parse(raw)?);
            }
            "--summary" => {
                i += 1;
                summary = Some(
                    rest.get(i)
                        .ok_or("goals replication-log: --summary needs text")?
                        .clone(),
                );
            }
            "--evidence-ref" => {
                i += 1;
                evidence_refs.push(
                    rest.get(i)
                        .ok_or("goals replication-log: --evidence-ref needs a reference")?
                        .clone(),
                );
            }
            "--testing-suggestion" | "--suggested-test" => {
                i += 1;
                suggested_human_test = Some(
                    rest.get(i)
                        .ok_or("goals replication-log: --testing-suggestion needs text")?
                        .clone(),
                );
            }
            "--by" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals replication-log: --by needs a label (a bare label for a person, or agent:<name>)")?;
                attested_by = parse_untrusted(raw)
                    .map_err(|e| format!("goals replication-log: --by refused: {e}"))?;
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals replication-log: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals replication-log: requires --project <dir>")?;
    let goal_id = goal_id.ok_or("goals replication-log: requires --goal <id>")?;
    let strategy = strategy.ok_or("goals replication-log: requires --strategy <name>")?;
    let hypothesis = hypothesis.ok_or("goals replication-log: requires --hypothesis <text>")?;
    let command = command.ok_or("goals replication-log: requires --command <text>")?;
    let outcome = outcome.ok_or("goals replication-log: requires --outcome <outcome>")?;
    let summary = summary.ok_or("goals replication-log: requires --summary <text>")?;

    let attempt = record_replication_attempt(
        &project_dir,
        NewReplicationAttempt {
            goal_id: goal_id.clone(),
            strategy,
            hypothesis,
            command,
            outcome,
            summary,
            evidence_refs,
            suggested_human_test,
            attested_by,
        },
    )?;

    let (catalog, _) = open_or_init_project(&project_dir)?;
    let replications = read_replications(&project_dir)?;
    let updated = judge_catalog(&catalog, &replications, Some(&goal_id))?;
    let judgement = updated.into_iter().next();

    if json_flag {
        print_json(&json!({
            "attempt": attempt,
            "judgement": judgement,
        }))?;
    } else {
        println!(
            "Logged replication '{}' for '{}' ({} -> {}) as {}: the judge lists it as an asserted road and never counts it",
            attempt.id,
            attempt.goal_id,
            attempt.strategy.as_str(),
            attempt.outcome.as_str(),
            describe(attempt.attestation().as_ref())
        );
        if let Some(j) = judgement {
            println!("  updated tier: {}", j.tier.as_str());
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_goals_approval_request(rest: &[String]) -> Result<ExitCode, String> {
    let mut project_dir: Option<PathBuf> = None;
    let mut goal_id: Option<String> = None;
    let mut kind = ApprovalRequestKind::ApproveGoal;
    let mut summary: Option<String> = None;
    let mut counterevidence: Option<String> = None;
    let mut rival_options: Vec<RivalOption> = Vec::new();
    let mut testing_suggestions: Vec<String> = Vec::new();
    let mut requested_by = "cli".to_owned();
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals approval-request: --project needs a directory path")?,
                ));
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(
                    rest.get(i)
                        .ok_or("goals approval-request: --goal needs a goal ID")?
                        .clone(),
                );
            }
            "--kind" => {
                i += 1;
                let raw = rest.get(i).ok_or(
                    "goals approval-request: --kind needs approve_goal|confirm_live|reopen_hold",
                )?;
                kind = ApprovalRequestKind::parse(raw)?;
            }
            "--summary" => {
                i += 1;
                summary = Some(
                    rest.get(i)
                        .ok_or("goals approval-request: --summary needs text")?
                        .clone(),
                );
            }
            "--counterevidence" => {
                i += 1;
                counterevidence = Some(
                    rest.get(i)
                        .ok_or("goals approval-request: --counterevidence needs text")?
                        .clone(),
                );
            }
            "--rival" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals approval-request: --rival needs <0xRVA>:<label>:<summary>")?;
                rival_options.push(parse_rival_arg(raw)?);
            }
            "--testing-suggestion" => {
                i += 1;
                testing_suggestions.push(
                    rest.get(i)
                        .ok_or("goals approval-request: --testing-suggestion needs text")?
                        .clone(),
                );
            }
            "--by" => {
                i += 1;
                requested_by = rest
                    .get(i)
                    .ok_or("goals approval-request: --by needs a label")?
                    .clone();
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals approval-request: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals approval-request: requires --project <dir>")?;
    let goal_id = goal_id.ok_or("goals approval-request: requires --goal <id>")?;
    let summary = summary.ok_or("goals approval-request: requires --summary <text>")?;

    let outcome = submit_approval_request(
        &project_dir,
        SubmitApprovalRequest {
            goal_id,
            kind,
            summary,
            counterevidence,
            rival_options,
            testing_suggestions,
            requested_by,
        },
    )?;

    if json_flag {
        print_json(&outcome)?;
    } else {
        match &outcome {
            SubmitApprovalOutcome::Queued {
                deduplicated,
                request,
                ..
            } => {
                let verb = if *deduplicated {
                    "Reused open"
                } else {
                    "Queued"
                };
                println!(
                    "{verb} approval request '{}' for '{}' [{}]",
                    request.id,
                    request.goal_id,
                    request.tier.as_str()
                );
            }
            SubmitApprovalOutcome::Bounced { reason, judgement } => {
                println!(
                    "Bounced approval request for '{}' [{}]: {reason}",
                    judgement.goal_id,
                    judgement.tier.as_str()
                );
                for rep in &judgement.suggested_replications {
                    println!("  try ({}): {}", rep.strategy.as_str(), rep.command_hint);
                }
            }
        }
    }
    Ok(match outcome {
        SubmitApprovalOutcome::Queued { .. } => ExitCode::SUCCESS,
        SubmitApprovalOutcome::Bounced { .. } => ExitCode::from(2),
    })
}

pub(crate) fn run_goals_approvals(rest: &[String]) -> Result<ExitCode, String> {
    let mut project_dir: Option<PathBuf> = None;
    let mut pending_only = false;
    let mut request_id: Option<String> = None;
    let mut wait = false;
    let mut timeout_secs: u64 = 300;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals approvals: --project needs a directory path")?,
                ));
            }
            "--pending-only" => pending_only = true,
            "--request-id" => {
                i += 1;
                request_id = Some(
                    rest.get(i)
                        .ok_or("goals approvals: --request-id needs a request ID")?
                        .clone(),
                );
            }
            "--wait" => wait = true,
            "--timeout-secs" | "--timeout" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals approvals: --timeout-secs needs a positive integer")?;
                timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-secs '{raw}'"))?;
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals approvals: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals approvals: requires --project <dir>")?;
    let (timed_out, mut snap) = if wait {
        wait_for_decisions(&project_dir, request_id.as_deref(), timeout_secs)?
    } else {
        (false, load_approval_queue(&project_dir)?)
    };

    if let Some(ref req_id) = request_id {
        snap.pending_clear.retain(|r| &r.id == req_id);
        snap.pending_needs_decision.retain(|r| &r.id == req_id);
        snap.stale_requests.retain(|r| &r.id == req_id);
        snap.decided.retain(|d| &d.request.id == req_id);
    }
    if pending_only {
        snap.decided.clear();
        snap.stale_requests.clear();
    }

    if json_flag {
        print_json(&json!({
            "timed_out": timed_out,
            "queue": snap,
        }))?;
    } else {
        println!(
            "approvals: clear={}, needs_decision={}, decided={}, stale={}, replications={}{}",
            snap.counts.pending_clear,
            snap.counts.pending_needs_decision,
            snap.counts.decided,
            snap.counts.stale,
            snap.counts.replications,
            if timed_out { " (wait timed out)" } else { "" }
        );
        for req in &snap.pending_needs_decision {
            println!(
                "  [NEEDS DECISION] {}  goal={}  rva={}  replications={}",
                req.id,
                req.goal_id,
                req.candidate_rva
                    .map_or_else(|| "none".to_owned(), |r| format!("0x{r:X}")),
                req.replications_tried.len()
            );
            if let Some(line) = model_line(req) {
                println!("{line}");
            }
            for hint in &req.testing_suggestions {
                println!("      test: {hint}");
            }
        }
        for req in &snap.pending_clear {
            println!(
                "  [CLEAR & READY ] {}  goal={}  rva={}  roads={}{}",
                req.id,
                req.goal_id,
                req.candidate_rva
                    .map_or_else(|| "none".to_owned(), |r| format!("0x{r:X}")),
                req.corroboration_roads.join(", "),
                if req.semantic_road_checked == Some(true) {
                    ""
                } else {
                    "  (meaning only claimed)"
                }
            );
            if let Some(line) = model_line(req) {
                println!("{line}");
            }
        }
        for res in snap.decided.iter().take(10) {
            println!(
                "  [DECIDED:{:<16}] {}  goal={}  by={}  reason={}",
                res.decision.decision.as_str(),
                res.request.id,
                res.request.goal_id,
                res.decision.decided_by,
                res.decision.reason
            );
            if let Some(line) = model_line(&res.request) {
                println!("{line}");
            }
        }
    }

    Ok(if timed_out {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

pub(crate) fn run_goals_approval_decide(rest: &[String]) -> Result<ExitCode, String> {
    let mut project_dir: Option<PathBuf> = None;
    let mut request_id: Option<String> = None;
    let mut all_clear = false;
    let mut decision: Option<ApprovalDecision> = None;
    let mut reason: Option<String> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut acknowledge_hold = false;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals approval-decide: --project needs a directory path")?,
                ));
            }
            "--request-id" => {
                i += 1;
                request_id = Some(
                    rest.get(i)
                        .ok_or("goals approval-decide: --request-id needs a request ID")?
                        .clone(),
                );
            }
            "--all-clear" => all_clear = true,
            "--decision" => {
                i += 1;
                let raw = rest.get(i).ok_or(
                    "goals approval-decide: --decision needs approve|hold|reject|needs_live_check",
                )?;
                decision = Some(ApprovalDecision::parse(raw)?);
            }
            "--reason" => {
                i += 1;
                reason = Some(
                    rest.get(i)
                        .ok_or("goals approval-decide: --reason needs text")?
                        .clone(),
                );
            }
            "--exe" => {
                i += 1;
                exe_path = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals approval-decide: --exe needs a file path")?,
                ));
            }
            "--acknowledge-hold" => acknowledge_hold = true,
            "--json" => json_flag = true,
            other => return Err(format!("goals approval-decide: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals approval-decide: requires --project <dir>")?;
    let reason = reason.ok_or("goals approval-decide: requires --reason <text>")?;

    if all_clear {
        if request_id.is_some() {
            return Err(
                "goals approval-decide: pass either --request-id or --all-clear, not both".into(),
            );
        }
        if let Some(d) = decision {
            if d != ApprovalDecision::Approved {
                return Err(
                    "goals approval-decide: --all-clear only supports --decision approve".into(),
                );
            }
        }
        let exe = exe_path
            .as_deref()
            .ok_or("goals approval-decide --all-clear: requires --exe <game.exe>")?;
        let (bytes, build) = read_exe(exe)?;
        let img =
            PeImage::from_file_bytes(&bytes).map_err(|e| format!("{}: {e}", exe.display()))?;
        let (report, catalog) =
            batch_approve_clear(&project_dir, None, &reason, &img, &build, "cli")?;
        if json_flag {
            print_json(&json!({
                "batch": report,
                "counts": catalog.counts(),
            }))?;
        } else {
            println!(
                "Batch approved {} Clear & Ready request(s) ({} skipped)",
                report.approved.len(),
                report.skipped.len()
            );
            for (req_id, why) in &report.skipped {
                println!("  skipped {req_id}: {why}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let req_id =
        request_id.ok_or("goals approval-decide: requires --request-id <id> (or --all-clear)")?;
    let decision = decision
        .ok_or("goals approval-decide: requires --decision approve|hold|reject|needs_live_check")?;
    let loaded_exe = match exe_path.as_deref() {
        Some(exe) => {
            let (bytes, build) = read_exe(exe)?;
            Some((bytes, build, exe.to_path_buf()))
        }
        None => None,
    };
    let (record, catalog) = match &loaded_exe {
        Some((bytes, build, path)) => {
            let img =
                PeImage::from_file_bytes(bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            decide_approval_request(
                &project_dir,
                &req_id,
                decision,
                &reason,
                acknowledge_hold,
                Some((&img, build.as_str())),
                "cli",
            )?
        }
        None => decide_approval_request(
            &project_dir,
            &req_id,
            decision,
            &reason,
            acknowledge_hold,
            None,
            "cli",
        )?,
    };

    if json_flag {
        print_json(&json!({
            "decision": record,
            "counts": catalog.counts(),
        }))?;
    } else {
        println!(
            "Recorded decision '{}' for request '{}' (goal '{}')",
            record.decision.as_str(),
            record.request_id,
            record.goal_id
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn read_exe(path: &Path) -> Result<(Vec<u8>, String), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let build = file_sha256(&bytes);
    Ok((bytes, build))
}
