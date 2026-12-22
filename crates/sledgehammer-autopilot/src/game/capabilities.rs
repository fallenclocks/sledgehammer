//! Read-only capability assessments. Persisted rows are never approval inputs.
use super::{output, plain_tree, ReadyGame};
use crate::{fence::Fence, recon, rundir::write_atomic};
use serde_json::{json, Value};
use sledgehammer_discover::{
    approvals::{judge_goal, load_approval_queue, ApprovalQueueSnapshot, ReplicationAttempt},
    cfg, flow,
    goals::{load_from_project, EvidenceStance, Goal, GoalCatalog, GoalStatus},
    model_approval::{is_model_label, model_approval_states, ModelApprovalStanding},
    naming::file_sha256,
    project::{read_private, Project, Writer},
};
use sledgehammer_scan::{is_valid_sha256, PeImage, Rva, SigError, TargetKind};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};

pub(super) const FILE: &str = "capabilities.json";
const SCHEMA: &str = "sledgehammer.capabilities/1";
const MAX_PATCH: usize = 128;

/// Private report and its independently constructed public projection.
pub struct Inventory {
    path: PathBuf,
    summary: Value,
    rows: Vec<Value>,
}
impl Inventory {
    /// Compact redacted counts and build identity.
    #[must_use]
    pub fn summary(&self) -> Value {
        self.summary.clone()
    }
    /// Current capabilities followed by unapproved prior-build hypotheses.
    #[must_use]
    pub fn page(&self, offset: usize, limit: usize) -> Value {
        let start = offset.min(self.rows.len());
        let end = (start + limit.clamp(1, 50)).min(self.rows.len());
        json!({"summary":self.summary,"offset":start,"total":self.rows.len(),"rows":self.rows[start..end],"next_offset":(end<self.rows.len()).then_some(end)})
    }
    /// Location for local callers only.
    #[must_use]
    pub fn local_path(&self) -> &Path {
        &self.path
    }
}

fn key(root: &Path, exe: &Path, digest: &str) -> Option<String> {
    let hash = file_sha256(&serde_json::to_vec(&(root, exe, digest)).ok()?);
    Some(hash[..24].to_owned())
}

fn model_only(standing: ModelApprovalStanding) -> bool {
    matches!(
        standing,
        ModelApprovalStanding::Waiting
            | ModelApprovalStanding::Incomplete
            | ModelApprovalStanding::Stands
    )
}

// Called only after the saved catalog's revision and build match the index.
// The approval reader reconciles a temporary copy and never saves it.
fn models(project: &Path, cat: &GoalCatalog) -> Result<HashSet<String>, String> {
    let matching = model_approval_states(project)?
        .into_iter()
        .filter_map(|state| {
            let request = state.request;
            if request.build != cat.build {
                return None;
            }
            let goal = cat.get(&request.goal_id)?;
            if goal.kind != request.goal_kind
                || goal.candidate.as_ref().and_then(|c| c.rva) != request.candidate_rva
            {
                return None;
            }
            Some((request.goal_id, state.standing))
        });
    Ok(blocked_models(matching))
}

// A confirmation applies only to its request. Other unresolved requests still block.
fn blocked_models(
    matching: impl Iterator<Item = (String, ModelApprovalStanding)>,
) -> HashSet<String> {
    matching
        .filter_map(|(id, standing)| model_only(standing).then_some(id))
        .collect()
}

fn review_timing(queue: &ApprovalQueueSnapshot) -> Value {
    let mut waits: Vec<_> = queue
        .decided
        .iter()
        .filter_map(|item| {
            let d = &item.decision;
            let r = &item.request;
            if d.build != queue.build
                || r.build != queue.build
                || d.goal_id != r.goal_id
                || is_model_label(&d.decided_by)
                || d.decided_by.trim().is_empty()
            {
                return None;
            }
            d.decided_ms.checked_sub(r.created_ms)
        })
        .collect();
    waits.sort_unstable();
    json!({"human_decisions":waits.len(),"longest_wait_ms":waits.last(),"shortest_wait_ms":waits.first()})
}

fn reviewed(cat: &GoalCatalog, g: &Goal, model: &HashSet<String>) -> bool {
    let a = cat.assess(g);
    g.status == GoalStatus::Approved
        && !model.contains(&g.id)
        && g.approval
            .as_ref()
            .is_some_and(|r| r.build == cat.build && !r.reason.trim().is_empty())
        && g.hold_reason.is_none()
        && g.held_from_build.is_none()
        && a.blocked_by.is_empty()
        && a.locator_verified_on_build
        && !a.has_stale_evidence
        && !a.has_contradictions
        && g.candidate.as_ref().is_some_and(|c| {
            c.kind == g.kind
                && !c.icf_shared
                && c.rva.is_some()
                && g.evidence.iter().any(|e| {
                    e.stance == EvidenceStance::Supporting
                        && e.build == cat.build
                        && (e.target_value.is_none() || e.target_value == c.rva)
                })
        })
}

/// Whether the goal's approval came from an older build.
fn is_carried(g: &Goal) -> bool {
    g.approval.as_ref().is_some_and(|a| a.carried.is_some())
}

fn relocation(g: &Goal, image: &PeImage<'_>) -> (&'static str, Option<u32>) {
    let unavailable = ("unavailable", None);
    let Some(mut c) = g.candidate.clone() else {
        return unavailable;
    };
    if g.kind == TargetKind::FieldOffset || c.kind != g.kind || c.signatures.is_empty() {
        return unavailable;
    }
    let old = c.rva.take();
    let mut found = None;
    for sig in &c.signatures {
        let rva = match sig.resolve(image) {
            Ok(rva) => rva,
            Err(SigError::NotFound { .. }) => return ("missing", None),
            Err(SigError::Ambiguous { .. }) => return ("ambiguous", None),
            Err(_) => return unavailable,
        };
        if c.kind.check(image, rva).is_err() {
            return unavailable;
        }
        if found.replace(rva.0).is_some_and(|v| v != rva.0) {
            return ("ambiguous", None);
        }
    }
    (if found == old { "unchanged" } else { "moved" }, found)
}

pub(crate) struct Prior {
    pub(crate) dir: PathBuf,
    cat: GoalCatalog,
    model: HashSet<String>,
    digest: String,
}

fn previous(project: &Path, root: &Path, exe: &Path) -> Option<Prior> {
    prior_projects(project, root, exe).next()
}

/// The finished projects of other builds of the same game, newest first.
pub(crate) fn prior_projects<'a>(
    project: &Path,
    root: &'a Path,
    exe: &'a Path,
) -> impl Iterator<Item = Prior> + 'a {
    let mut choices = Vec::new();
    let base = project.parent().unwrap_or(project);
    let entries = fs::read_dir(base)
        .and_then(|entries| entries.take(257).collect::<Result<Vec<_>, _>>())
        .ok()
        .filter(|entries| entries.len() <= 256)
        .unwrap_or_default();
    for entry in entries {
        let dir = entry.path();
        let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.len() != 24
            || !name.bytes().all(|b| b.is_ascii_hexdigit())
            || dir == project
            || output(root, base, name).ok().as_ref() != Some(&dir)
        {
            continue;
        }
        let Ok(bytes) = read_private(&dir, Path::new("project.json"), 4096) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(build) = manifest["main_sha256"]
            .as_str()
            .filter(|s| is_valid_sha256(s))
        else {
            continue;
        };
        let digest = if key(root, exe, build).as_deref() == Some(name) {
            build.to_owned()
        } else {
            let Ok(bytes) = read_private(&dir, Path::new(FILE), 8 * 1024 * 1024) else {
                continue;
            };
            let Ok(report) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let Some(d) = report["installation_digest"]
                .as_str()
                .filter(|s| is_valid_sha256(s))
            else {
                continue;
            };
            if report["schema"] != SCHEMA
                || report["build"] != build
                || key(root, exe, d).as_deref() != Some(name)
            {
                continue;
            }
            d.to_owned()
        };
        let Ok(time) = fs::symlink_metadata(dir.join("goals.json")).and_then(|m| m.modified())
        else {
            continue;
        };
        choices.push((time, dir, build.to_owned(), digest));
    }
    choices.sort_unstable();
    choices
        .into_iter()
        .rev()
        .take(8)
        .filter_map(move |(_, dir, build, digest)| {
            let mission = super::offline(root, exe, &dir).ok()?;
            let run = super::existing(&mission).ok()??;
            if run.read_state().ok()?.status != crate::rundir::RunStatus::Finished
                || super::halted(&run).ok()?.is_some()
                || recon::read_recon(&run.recon_path()).ok()?.exe_sha256 != build
            {
                return None;
            }
            let prior_project = Project::open(&dir).ok()?;
            if prior_project.main_sha256 != build {
                return None;
            }
            let cat = load_from_project(&dir).ok()??;
            if cat.build != build
                || cat
                    .project_revision
                    .as_ref()
                    .is_none_or(|r| r != &prior_project.revision)
            {
                return None;
            }
            Some(Prior {
                model: models(&dir, &cat).ok()?,
                dir,
                cat,
                digest,
            })
        })
}

// Build a one-goal scratch catalog. No prior evidence, approval or expected
// address participates in deterministic verification on the new build.
fn confirm_relocation(
    g: &Goal,
    build: &str,
    image: &PeImage<'_>,
    fence: &Fence,
    rva: Option<u32>,
) -> bool {
    let Ok(mut scratch) = GoalCatalog::new_empty(build, None) else {
        return false;
    };
    let mut probe = g.clone();
    probe.status = GoalStatus::Lead;
    probe.approval = None;
    probe.evidence.clear();
    probe.depends_on.clear();
    let Some(candidate) = probe.candidate.as_mut() else {
        return false;
    };
    candidate.rva = None;
    candidate.fn_rva = None;
    candidate.verified_build = None;
    scratch.goals.push(probe);
    scratch
        .verify_goal(&g.id, image, build)
        .is_ok_and(|v| v.ok && v.resolved_value == rva)
        && fence.check_goal(&scratch.goals[0]).is_ok()
}

fn module_ids(report: &Value) -> Vec<Value> {
    report["modules"]
        .as_array()
        .into_iter()
        .flatten()
        .take(64)
        .filter_map(|m| {
            let id = m["module_id"].as_str()?;
            let sha = m["sha256"].as_str()?;
            if !is_valid_sha256(sha)
                || !(2..=6).contains(&id.len())
                || !id.starts_with('m')
                || !id[1..].bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            Some(json!({"module_id":id,"sha256":sha}))
        })
        .collect()
}

// Accept only a direct write at the actual anchor, with a single receiver,
// exact offset and exact scalar width. A nearby read is insufficient.
fn typed_writer(g: &Goal, image: &PeImage<'_>) -> bool {
    let Some(c) = &g.candidate else { return false };
    let (Some(spec), Some(entry), Some(offset)) = (&c.field_spec, c.fn_rva, c.rva) else {
        return false;
    };
    if g.kind != TargetKind::FieldOffset
        || spec.owner.trim().is_empty()
        || image.function_start(entry) != Some(Rva(entry))
    {
        return false;
    }
    let Ok(graph) = cfg::from_image(image, Rva(entry)) else {
        return false;
    };
    let report = flow::analyze(&graph, [Some(1), None, None, None], flow::Limits::default());
    report.issues.is_empty()
        && c.signatures.iter().any(|sig| {
            let Some(Ok(anchor)) = sig.code_anchor(image) else {
                return false;
            };
            report.sites.iter().any(|site| {
                site.site == anchor.0
                    && !site.unknown
                    && matches!(site.kind, flow::Kind::Write | flow::Kind::ReadWrite)
                    && u64::from(site.width) == spec.value_type.size()
                    && site.field.as_ref().is_some_and(|field| {
                        field.owner == 1
                            && field.path.is_empty()
                            && field.offset == i64::from(offset)
                    })
            })
        })
}

fn eligible_chain(
    cat: &GoalCatalog,
    locally_eligible: impl Fn(usize, &Goal) -> bool,
) -> HashSet<&String> {
    // Only locally eligible roots start the queue. A missing parent, cycle or
    // failed review leaves at least one prerequisite outstanding for each dependent.
    let mut dependents: HashMap<&String, Vec<usize>> = HashMap::new();
    let mut remaining = vec![0; cat.goals.len()];
    let mut ready = VecDeque::new();
    for (index, goal) in cat.goals.iter().enumerate() {
        if !locally_eligible(index, goal) {
            continue;
        }
        remaining[index] = goal.depends_on.len();
        if goal.depends_on.is_empty() {
            ready.push_back(index);
        }
        for parent in &goal.depends_on {
            dependents.entry(parent).or_default().push(index);
        }
    }
    let mut eligible = HashSet::new();
    while let Some(index) = ready.pop_front() {
        let id = &cat.goals[index].id;
        eligible.insert(id);
        if let Some(children) = dependents.remove(id) {
            for child in children {
                remaining[child] -= 1;
                if remaining[child] == 0 {
                    ready.push_back(child);
                }
            }
        }
    }
    eligible
}

// The prior image is unavailable. Only consider saved review and locator records here.
fn prior_reviewed<'a>(cat: &'a GoalCatalog, model: &HashSet<String>) -> HashSet<&'a String> {
    eligible_chain(cat, |_, g| {
        reviewed(cat, g, model)
            && g.candidate.as_ref().is_some_and(|c| {
                !c.signatures.is_empty()
                    && (g.kind != TargetKind::FieldOffset
                        || (c.fn_rva.is_some()
                            && c.field_spec
                                .as_ref()
                                .is_some_and(|spec| !spec.owner.trim().is_empty())))
            })
    })
}

fn current(
    cat: &GoalCatalog,
    model: &HashSet<String>,
    image: &PeImage<'_>,
    fence: &Fence,
    attempts: &[ReplicationAttempt],
) -> Vec<Value> {
    let mut checked = cat.clone();
    let mut rows = Vec::with_capacity(cat.goals.len());
    for g in &cat.goals {
        let a = cat.assess(g);
        let allowed = fence.check_goal(g).is_ok();
        let verified = allowed
            && g.candidate.is_some()
            && checked
                .verify_goal(&g.id, image, &cat.build)
                .is_ok_and(|v| v.ok)
            && checked
                .get(&g.id)
                .is_some_and(|goal| fence.check_goal(goal).is_ok());
        let writer = verified && g.kind == TargetKind::FieldOffset && typed_writer(g, image);
        let supported = g.candidate.as_ref().is_some_and(|c| {
            !c.icf_shared
                && c.kind == g.kind
                && c.rva.is_some()
                && (g.kind != TargetKind::FieldOffset || writer)
        });
        let owner = reviewed(cat, g, model);
        let semantic = verified
            && supported
            && !a.has_contradictions
            && !a.has_stale_evidence
            && g.status != GoalStatus::Held
            && a.blocked_by.is_empty()
            && judge_goal(cat, g, attempts).semantic_road_checked;
        let (blocker, next) = if !allowed {
            ("protected", "Skip protected regions.")
        } else if g.status == GoalStatus::Held {
            ("held", "Resolve the hold with the owner.")
        } else if !a.blocked_by.is_empty() {
            ("dependency", "Resolve prerequisite goals first.")
        } else if a.has_stale_evidence {
            ("stale", "Collect evidence on the current build.")
        } else if a.has_contradictions {
            ("conflict", "Investigate conflicting evidence locally.")
        } else if g.candidate.is_none() {
            (
                "undiscovered",
                "Inspect local anchors and gather independent evidence.",
            )
        } else if !supported {
            (
                "unsupported",
                "Confirm a unique bound target and verify field writers independently.",
            )
        } else if !verified || !a.locator_verified_on_build {
            ("verification", "Run verify_candidates on this build.")
        } else if !owner {
            ("owner_review", "Check evidence and request owner review.")
        } else if semantic && writer {
            (
                "preview_only",
                "Inspect the typed field preview and confirm lifetime and owner identity locally.",
            )
        } else if semantic {
            (
                "contract_review",
                "Review the binding contract locally before any use.",
            )
        } else {
            (
                "semantic_gap",
                "Validate behavior and the contract independently before use.",
            )
        };
        let contract = match &g.candidate {
            Some(c) if c.field_spec.is_some() => "typed_field",
            Some(c) if c.contract.is_some() => "legacy",
            _ => "absent",
        };
        let eligible = owner && verified && supported;
        let review = if model.contains(&g.id) {
            "model"
        } else if owner {
            "reviewed"
        } else {
            "required"
        };
        rows.push(json!({
            "type":"current","goal_id":g.id,"depends_on":g.depends_on,
            "blocked_by":a.blocked_by,"field_writer_verified":writer,
            "abi":if g.kind==TargetKind::Function {"unknown"}else{"not_applicable"}, "package_preview_eligible":eligible,"contract_complete":writer,
            "withheld_reason":if eligible{None}else{Some(blocker)},"semantic_road_checked":semantic,
            "candidate_rva":if verified && supported && a.blocked_by.is_empty() && g.kind!=TargetKind::FieldOffset && g.status!=GoalStatus::Held && !a.has_contradictions && !a.has_stale_evidence {g.candidate.as_ref().and_then(|c|c.rva)}else{None},
            "field_offset":if writer && eligible {g.candidate.as_ref().and_then(|c|c.rva)}else{None},
            "field_type":g.candidate.as_ref().and_then(|c|c.field_spec.as_ref()).map(|f|&f.value_type),
            "kind":g.kind.as_str(),"status":g.status.as_str(),"contract":contract,
            "verification":verified,"semantic_status":if semantic {"tool_checked"}else{"unverified"},"owner_review":review,
            "structurally_reviewed":owner && verified && supported,"blocker":blocker,
            "next_step":next,"activated":false
        }));
    }
    let eligible = eligible_chain(cat, |index, _| {
        rows[index]["package_preview_eligible"] == true
    });
    for (g, row) in cat.goals.iter().zip(&mut rows) {
        let blocked: Vec<_> = g
            .depends_on
            .iter()
            .filter(|id| !eligible.contains(*id))
            .collect();
        if !blocked.is_empty() {
            row["blocked_by"] = json!(blocked);
            row["candidate_rva"] = Value::Null;
            row["field_offset"] = Value::Null;
            if row["package_preview_eligible"] == true || row["blocker"] == "dependency" {
                row["package_preview_eligible"] = json!(false);
                row["structurally_reviewed"] = json!(false);
                row["withheld_reason"] = json!("dependency");
                row["blocker"] = json!("dependency");
                row["next_step"] =
                    json!("Verify prerequisite bindings and obtain current owner review.");
            }
        }
    }
    rows
}
/// Rebuild from local, validated inputs. Does not change goals or approvals.
///
/// # Errors
/// Returns a fixed diagnostic if the current project or image cannot be checked or saved.
pub(super) fn refresh(ready: &ReadyGame) -> Result<Inventory, String> {
    build_inventory(
        ready,
        ready.installation_digest(),
        &ready.modules().summary(),
    )
    .map_err(|_| "Could not validate or save the local capability inventory.".into())
}

fn package_preview(rows: &[Value]) -> Value {
    let mut reasons = std::collections::BTreeMap::new();
    let mut sample = Vec::new();
    let mut eligible = 0;
    let mut pending_behavior = 0;
    let mut uncertain_contracts = 0;
    for row in rows {
        if row["package_preview_eligible"] == true {
            eligible += 1;
            pending_behavior += usize::from(row["semantic_road_checked"] != true);
            uncertain_contracts += usize::from(row["contract_complete"] != true);
            if sample.len() < 8 {
                sample.push(json!({
                    "goal_id":row["goal_id"],"kind":row["kind"],"candidate_rva":row["candidate_rva"],
                    "field_type":row["field_type"],"field_offset":row["field_offset"],
                    "abi":row["abi"],"contract":row["contract"],"semantic_status":row["semantic_status"]
                }));
            }
        } else if let Some(reason) = row["withheld_reason"].as_str() {
            *reasons.entry(reason).or_insert(0_usize) += 1;
        }
    }
    json!({
        "scope":"locator_preview_only","eligible":eligible,"withheld":rows.len()-eligible,
        "withheld_reasons":reasons,"pending_behavior":pending_behavior,
        "uncertain_contracts":uncertain_contracts,"sample":sample,
        "exported":false,"activated":false,"call_ready":false,
        "next_step":"Review behavior and contracts locally before considering export. Do not call unknown ABIs."
    })
}
fn candidate_conflicts(current: &Goal, rva: Option<u32>) -> bool {
    current
        .candidate
        .as_ref()
        .is_some_and(|c| c.icf_shared || (rva.is_some() && c.rva != rva))
}
fn verify_inputs(
    project: &Path,
    cat: &GoalCatalog,
    queue: &ApprovalQueueSnapshot,
    model: &HashSet<String>,
) -> Result<(), String> {
    if load_approval_queue(project)? != *queue
        || models(project, cat)? != *model
        || load_from_project(project)?.as_ref() != Some(cat)
    {
        return Err("Inventory inputs changed.".into());
    }
    Ok(())
}

fn build_inventory(ready: &ReadyGame, digest: &str, modules: &Value) -> Result<Inventory, String> {
    let game = &ready.mission.game;
    let root = game.install.as_deref().ok_or("install")?;
    let project = &game.project;
    let exe = &game.exe;
    let build = &ready.recon.exe_sha256;
    let name = key(root, exe, digest).ok_or("key")?;
    if !is_valid_sha256(digest)
        || output(root, project.parent().ok_or("base")?, &name)
            .ok()
            .as_ref()
            != Some(project)
        || ready.recon.refuses_all().is_some()
    {
        return Err("identity".into());
    }
    plain_tree(project).map_err(|_| "tree")?;
    let cat = load_from_project(project)?.ok_or("goals")?;
    let indexed = Project::open(project)?;
    if &cat.build != build
        || indexed.main_sha256 != *build
        || cat
            .project_revision
            .as_ref()
            .is_none_or(|r| r != &indexed.revision)
    {
        return Err("build".into());
    }
    let bytes = read_private(
        root,
        exe.strip_prefix(root).map_err(|_| "exe")?,
        recon::MAX_EXE_BYTES,
    )
    .map_err(|_| "image")?;
    if file_sha256(&bytes) != *build {
        return Err("changed".into());
    }
    let image = PeImage::from_file_bytes(&bytes).map_err(|_| "parse")?;
    let fence = Fence::new(&ready.mission, &ready.recon, project);
    let queue = load_approval_queue(project)?;
    if queue.build != cat.build {
        return Err("queue".into());
    }
    let model = models(project, &cat)?;
    let mut rows = current(&cat, &model, &image, &fence, &queue.replications);
    let preview = package_preview(&rows);
    let reviewed_count = rows
        .iter()
        .filter(|r| r["structurally_reviewed"] == true)
        .count();
    let prior = previous(project, root, exe);
    let mut truncated = false;
    if let Some(old) = &prior {
        let eligible = prior_reviewed(&old.cat, &old.model);
        for g in old
            .cat
            .goals
            .iter()
            .filter(|g| eligible.contains(&g.id))
            // A carried approval is a current capability, no hypothesis.
            .filter(|g| cat.get(&g.id).is_none_or(|now| !is_carried(now)))
            .take(MAX_PATCH + 1)
        {
            if rows.len() - cat.goals.len() == MAX_PATCH {
                truncated = true;
                break;
            }
            let (mut status, mut rva) = relocation(g, &image);
            if cat.get(&g.id).is_some_and(|current| {
                let a = cat.assess(current);
                current.status == GoalStatus::Held
                    || current.kind != g.kind
                    || a.has_stale_evidence
                    || a.has_contradictions
                    || !a.blocked_by.is_empty()
                    || fence.check_goal(current).is_err()
                    || candidate_conflicts(current, rva)
            }) {
                status = "blocked";
                rva = None;
            }
            if rva.is_some() && !confirm_relocation(g, build, &image, &fence, rva) {
                status = "unavailable";
                rva = None;
            }
            let next=match status{
                "blocked"=>"Resolve the current hold, prerequisite or conflict before comparing this target.",
                "ambiguous"=>"Find an independent locator that distinguishes the matching targets.",
                "missing"=>"Search the new build for fresh anchors. Do not reuse the prior address.",
                "unavailable"=>"Check target support and verify writer provenance locally.",
                "moved"=>"Inspect the new location and collect fresh evidence before owner review.",
                _=>"Recheck behavior on this build even though the address is unchanged.",
            };
            rows.push(json!({
                "type":"patch_hypothesis","goal_id":g.id,"kind":g.kind.as_str(),
                "candidate_rva":rva,"relocation":status,"owner_review":"required",
                "semantic_status":"unverified","approved":false,"activated":false,
                "next_step":next
            }));
        }
    }
    for row in &mut rows {
        row["module_id"] = json!("main");
        row["module_sha256"] = json!(build);
        row["installation_digest"] = json!(digest);
    }
    let count = |key: &str, value: &str| rows.iter().filter(|r| r[key] == value).count();
    let summary = json!({
        "package_preview":preview,"review_timing":review_timing(&queue),
        "schema":SCHEMA,"build":build,"installation_digest":digest,"modules":module_ids(modules),
        "goals":cat.goals.len(),"discovered":cat.goals.iter().filter(|g|g.candidate.is_some()).count(),
        "structurally_reviewed":reviewed_count,"carried":cat.goals.iter().filter(|g|is_carried(g)).count(),"semantically_verified":count("semantic_status","tool_checked"),
        "held":count("status","held"),"semantic_gaps":count("blocker","semantic_gap"),
        "previous_build":prior.as_ref().map(|p|&p.cat.build),
        "previous_installation_digest":prior.as_ref().map(|p|&p.digest),
        "comparison":if prior.is_some() {"available"}else{"unavailable"},
        "patch_counts":{"moved":count("relocation","moved"),"missing":count("relocation","missing"),
            "unchanged":count("relocation","unchanged"),"ambiguous":count("relocation","ambiguous"),
            "blocked":count("relocation","blocked"),"unavailable":count("relocation","unavailable")},
        "patch_hypotheses":rows.len()-cat.goals.len(),"patch_truncated":truncated,"activated":0
    });
    let mut report = summary.clone();
    report["rows"] = Value::Array(rows.clone());
    let path = project.join(FILE);
    let encoded = serde_json::to_vec_pretty(&report).map_err(|_| "serialize")?;
    let changed = read_private(project, Path::new(FILE), encoded.len() as u64)
        .ok()
        .as_ref()
        != Some(&encoded);
    // Revalidate even a byte-identical cache hit. A hold need not change the revision.
    ready.require_active()?;
    ready.check_current()?;
    ready.require_active()?;
    let _writer = changed.then(|| Writer::acquire(project)).transpose()?;
    verify_inputs(project, &cat, &queue, &model)?;
    ready.require_active()?;
    if changed {
        write_atomic(&path, &encoded)?;
        verify_inputs(project, &cat, &queue, &model)?;
    }
    Ok(Inventory {
        path,
        summary,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::fixture_exe;
    use sledgehammer_discover::goals::{
        save_to_project, EvidenceItem, EvidenceKind, GoalCandidate,
    };
    use sledgehammer_scan::{BytePattern, Signature};
    const ID: &str = "private.target";
    const MARK: [u8; 9] = [0x48, 0x83, 0xec, 0x28, 0xb8, 0x40, 0x30, 0x20, 0x10];
    fn seed(cat: &mut GoalCatalog) {
        let f = fixture_exe();
        let build = file_sha256(&f.bytes);
        let image = PeImage::from_file_bytes(&f.bytes).unwrap();
        cat.add_custom_goal(
            Some(ID),
            "Private title",
            "Synthetic test",
            None,
            Some(TargetKind::Function),
        )
        .unwrap();
        let c = GoalCandidate {
            kind: TargetKind::Function,
            rva: Some(f.fn_script),
            fn_rva: None,
            signatures: vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 B8 40 30 20 10").unwrap(),
                offset: 0,
                rip: None,
            }],
            contract: Some("private contract".into()),
            field_spec: None,
            icf_shared: false,
            hook_mechanism: None,
            verified_build: None,
            verification_errors: vec![],
            counterevidence: Some(
                "Reject any second matching function in the synthetic image.".into(),
            ),
        };
        let e = EvidenceItem {
            id: "sample".into(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "Synthetic marker".into(),
            source_ref: "fixture".into(),
            build: build.clone(),
            project_revision: None,
            target_value: Some(f.fn_script),
            stale: false,
            attested_by: Some(serde_json::from_str(r#""person:fixture""#).unwrap()),
        };
        cat.propose_lead(ID, c, vec![e]).unwrap();
        cat.approve_goal(ID, "Synthetic owner review", false, &image, &build)
            .unwrap();
    }
    fn variant(first: bool, second: bool) -> Vec<u8> {
        let mut bytes = fixture_exe().bytes;
        let i = bytes.windows(MARK.len()).position(|w| w == MARK).unwrap();
        if second {
            bytes.copy_within(i..i + 24, i + 64);
        }
        if !first {
            bytes[i..i + 24].fill(0x90);
        }
        bytes
    }
    #[test]
    fn approval_stays_with_the_reviewed_binding() {
        let f = fixture_exe();
        let build = file_sha256(&f.bytes);
        let image = PeImage::from_file_bytes(&f.bytes).unwrap();
        let mut cat = GoalCatalog::new_empty(&build, None).unwrap();
        seed(&mut cat);
        let original = cat.get(ID).unwrap().clone();
        let candidate = original.candidate.clone().unwrap();
        let mut evidence = original.evidence[0].clone();
        evidence.id = "corroboration".into();
        cat.propose_lead(ID, candidate.clone(), vec![evidence.clone()])
            .unwrap();
        assert_eq!(cat.get(ID).unwrap().approval, original.approval);
        assert_eq!(cat.get(ID).unwrap().candidate, original.candidate);

        evidence.id = "alternate".into();
        let mut different_signature = candidate.clone();
        different_signature.signatures = vec![Signature::Pattern {
            pattern: BytePattern::parse("48 83 EC 28 B8 40 30 20 10").unwrap(),
            offset: 1,
            rip: None,
        }];
        let mut signature_only = different_signature.clone();
        signature_only.rva = None;
        let mut missing_contract = candidate.clone();
        missing_contract.contract = None;
        for other in [signature_only, different_signature, missing_contract] {
            let mut changed = cat.clone();
            changed
                .propose_lead(ID, other, vec![evidence.clone()])
                .unwrap();
            changed.verify_goal(ID, &image, &build).unwrap();
            let g = changed.get(ID).unwrap();
            assert_eq!(g.status, GoalStatus::Held);
            assert!(g.approval.is_none());
            assert_eq!(g.candidate, original.candidate);
        }
        let mut incomplete = cat.clone();
        incomplete
            .get_mut(ID)
            .unwrap()
            .candidate
            .as_mut()
            .unwrap()
            .rva = None;
        assert!(!incomplete.verify_goal(ID, &image, &build).unwrap().ok);
        assert_eq!(incomplete.get(ID).unwrap().status, GoalStatus::Held);

        evidence.kind = EvidenceKind::LiveDifferential;
        let same = cat
            .record_live_observation(ID, Some(candidate.clone()), evidence.clone())
            .unwrap();
        assert_eq!(same.approval, original.approval);
        assert_eq!(same.candidate, original.candidate);
        evidence.id = "alternate-live".into();
        let mut other = candidate;
        other.rva = Some(f.fn_script + 64);
        evidence.target_value = other.rva;
        let g = cat
            .record_live_observation(ID, Some(other), evidence)
            .unwrap();
        assert_eq!(g.status, GoalStatus::Held);
        assert!(g.approval.is_none());
        assert_eq!(g.candidate, original.candidate);
    }

    #[test]
    fn preview_requires_every_reviewed_ancestor() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("install");
        fs::create_dir(&root).unwrap();
        let f = fixture_exe();
        fs::write(root.join("Fixture.exe"), &f.bytes).unwrap();
        let ready = super::super::prepare(
            &root,
            Some(Path::new("Fixture.exe")),
            Some(&tmp.path().join("projects")),
        )
        .unwrap()
        .ready
        .unwrap();
        let fence = Fence::new(&ready.mission, &ready.recon, &ready.mission.game.project);
        let image = PeImage::from_file_bytes(&f.bytes).unwrap();
        let mut cat = GoalCatalog::new_empty(&file_sha256(&f.bytes), None).unwrap();
        seed(&mut cat);
        let mut parent = cat.goals[0].clone();
        parent.id = "parent".into();
        let mut ancestor = parent.clone();
        ancestor.id = "ancestor".into();
        cat.goals[0].depends_on.push(parent.id.clone());
        parent.depends_on.push(ancestor.id.clone());
        // Child-first order exercises propagation against catalog order.
        cat.goals.extend([parent, ancestor]);
        let preview =
            |cat: &GoalCatalog, model: HashSet<String>| current(cat, &model, &image, &fence, &[]);
        let rows = preview(&cat, HashSet::new());
        assert_eq!(package_preview(&rows)["eligible"], 3);
        let mut reversed = cat.clone();
        reversed.goals.reverse();
        assert_eq!(
            package_preview(&preview(&reversed, HashSet::new()))["eligible"],
            3
        );
        let blocked = |rows: Vec<Value>| {
            assert!(rows[0]["candidate_rva"].is_null());
            assert!(rows[0]["field_offset"].is_null());
            assert_eq!(rows[0]["withheld_reason"], "dependency");
            assert_eq!(rows[0]["blocked_by"], json!(["parent"]));
            assert_eq!(package_preview(&rows)["eligible"], 0);
        };
        assert_eq!(prior_reviewed(&cat, &HashSet::new()).len(), 3);
        let model = HashSet::from(["ancestor".into()]);
        assert!(prior_reviewed(&cat, &model).is_empty());
        blocked(preview(&cat, model));
        for dependency in ["missing", ID] {
            let mut invalid = cat.clone();
            invalid.goals[2].depends_on.push(dependency.into());
            assert!(prior_reviewed(&invalid, &HashSet::new()).is_empty());
            blocked(preview(&invalid, HashSet::new()));
        }
        let mut lead = cat.clone();
        lead.goals[2].status = GoalStatus::Lead;
        lead.goals[2].approval = None;
        assert!(prior_reviewed(&lead, &HashSet::new()).is_empty());
        blocked(preview(&lead, HashSet::new()));
        let mut unverified = cat.clone();
        unverified.goals[2]
            .candidate
            .as_mut()
            .unwrap()
            .verified_build = None;
        assert!(prior_reviewed(&unverified, &HashSet::new()).is_empty());
        blocked(preview(&unverified, HashSet::new()));
        cat.goals[2].candidate.as_mut().unwrap().rva = Some(f.fn_script + 64);
        cat.goals[2].evidence[0].target_value = Some(f.fn_script + 64);
        blocked(preview(&cat, HashSet::new()));
    }

    #[test]
    fn model_standing_requires_human_review() {
        use ModelApprovalStanding::{Confirmed, Incomplete, Overturned, Stands, Waiting};
        for order in [[Waiting, Confirmed], [Confirmed, Waiting]] {
            assert!(
                blocked_models(order.into_iter().map(|state| (ID.to_owned(), state))).contains(ID)
            );
        }
        assert!(blocked_models(std::iter::once((ID.to_owned(), Confirmed))).is_empty());
        for state in [Waiting, Incomplete, Stands] {
            assert!(model_only(state));
        }
        for state in [Confirmed, Overturned] {
            assert!(!model_only(state));
        }
    }
    #[test]
    fn independent_relocation_and_review() {
        let f = fixture_exe();
        let mut cat = GoalCatalog::new_empty(&file_sha256(&f.bytes), None).unwrap();
        seed(&mut cat);
        let g = cat.get(ID).unwrap();
        assert!(reviewed(&cat, g, &HashSet::new()));
        assert!(!reviewed(&cat, g, &HashSet::from([ID.to_owned()])));
        for (first, second, status, rva) in [
            (true, false, "unchanged", Some(f.fn_script)),
            (false, true, "moved", Some(f.fn_script + 64)),
            (true, true, "ambiguous", None),
            (false, false, "missing", None),
        ] {
            assert_eq!(candidate_conflicts(g, rva), status == "moved");
            let bytes = variant(first, second);
            assert_eq!(
                relocation(g, &PeImage::from_file_bytes(&bytes).unwrap()),
                (status, rva)
            );
        }
        let mut stale = g.clone();
        stale.evidence[0].stale = true;
        assert!(!reviewed(&cat, &stale, &HashSet::new()));
        let mut held = g.clone();
        held.status = GoalStatus::Held;
        assert!(!reviewed(&cat, &held, &HashSet::new()));
    }
    #[test]
    fn inventory_tracks_only_same_install() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("install");
        let base = tmp.path().join("projects");
        fs::create_dir(&root).unwrap();
        let exe = root.join("Fixture.exe");
        let run = |bytes: Vec<u8>| {
            fs::write(&exe, bytes).unwrap();
            super::super::prepare(&root, Some(Path::new("Fixture.exe")), Some(&base))
                .unwrap()
                .ready
                .unwrap()
        };
        let old = run(variant(true, false));
        let dir = &old.mission.game.project;
        let mut cat = load_from_project(dir).unwrap().unwrap();
        seed(&mut cat);
        save_to_project(dir, &cat).unwrap();
        let report = old.inventory().unwrap();
        assert_eq!(report.summary()["structurally_reviewed"], 1);
        assert!(!report.page(0, 50).to_string().contains("private contract"));
        assert_eq!(load_from_project(dir).unwrap().unwrap(), cat);
        let row = report.rows.iter().find(|r| r["goal_id"] == ID).unwrap();
        assert_eq!(row["semantic_status"], "unverified");
        assert_eq!(row["candidate_rva"], fixture_exe().fn_script);
        assert_eq!(row["module_id"], "main");
        let preview = &report.summary()["package_preview"];
        assert_eq!(preview["eligible"], 1);
        assert_eq!(preview["sample"][0]["abi"], "unknown");
        assert_eq!(preview["pending_behavior"], 1);
        assert_eq!(preview["uncertain_contracts"], 1);
        for flag in ["activated", "exported", "call_ready"] {
            assert_eq!(preview[flag], false);
        }
        assert_eq!(report.page(0, 1)["next_offset"], 1);
        assert_eq!(report.page(1, 1)["rows"][0], report.rows[1]);
        assert_eq!(
            report.page(report.rows.len() - 1, 50)["next_offset"],
            Value::Null
        );
        assert_eq!(report.page(usize::MAX, usize::MAX)["rows"], json!([]));
        let mut shared = cat.clone();
        shared
            .get_mut(ID)
            .unwrap()
            .candidate
            .as_mut()
            .unwrap()
            .icf_shared = true;
        assert!(!reviewed(&shared, shared.get(ID).unwrap(), &HashSet::new()));
        // Same EXE under a different companion digest is still a separate project.
        let install = old.mission.game.install.as_ref().unwrap();
        let old_exe = &old.mission.game.exe;
        let sibling = dir
            .parent()
            .unwrap()
            .join(key(install, old_exe, &file_sha256(b"changed companion")).unwrap());
        let prior = previous(&sibling, install, old_exe).unwrap();
        assert_eq!(prior.cat.build, old.recon.exe_sha256);
        assert_eq!(prior.digest, old.recon.exe_sha256);
        let queue = load_approval_queue(dir).unwrap();
        let model = models(dir, &cat).unwrap();
        verify_inputs(dir, &cat, &queue, &model).unwrap();
        let mut changed = cat.clone();
        changed.hold_goal(ID, "Owner review").unwrap();
        save_to_project(dir, &changed).unwrap();
        assert!(verify_inputs(dir, &cat, &queue, &model).is_err());
        save_to_project(dir, &cat).unwrap();
        let mut missing_revision = cat.clone();
        missing_revision.project_revision = None;
        save_to_project(dir, &missing_revision).unwrap();
        assert!(previous(&sibling, install, old_exe).is_none());
        assert!(old.inventory().is_err());
        assert_eq!(load_from_project(dir).unwrap().unwrap(), missing_revision);
        save_to_project(dir, &cat).unwrap();
        let new = run(variant(false, true));
        let report = new.inventory().unwrap();
        assert_eq!(report.summary()["patch_hypotheses"], 1);
        assert_eq!(report.rows.last().unwrap()["relocation"], "moved");
        assert_eq!(report.rows.last().unwrap()["approved"], false);
        assert!(previous(&new.mission.game.project, &base, &exe).is_none());
        assert!(previous(&new.mission.game.project, &root, &root.join("other.exe")).is_none());
        let before = fs::read(report.local_path()).unwrap();
        new.inventory().unwrap();
        assert_eq!(before, fs::read(report.local_path()).unwrap());
        assert_eq!(
            report.rows.last().unwrap()["candidate_rva"],
            fixture_exe().fn_script + 64
        );
        assert!(load_from_project(&new.mission.game.project)
            .unwrap()
            .unwrap()
            .get(ID)
            .is_none());
        let new_dir = &new.mission.game.project;
        let mut held = load_from_project(new_dir).unwrap().unwrap();
        held.add_custom_goal(
            Some(ID),
            "Synthetic",
            "Held for testing",
            None,
            Some(TargetKind::Function),
        )
        .unwrap();
        held.hold_goal(ID, "Synthetic hold").unwrap();
        save_to_project(new_dir, &held).unwrap();
        let blocked = new.inventory().unwrap();
        let hypothesis = blocked.rows.last().unwrap();
        assert_eq!(hypothesis["relocation"], "blocked");
        assert!(hypothesis["candidate_rva"].is_null());
        assert_eq!(load_from_project(dir).unwrap().unwrap(), cat);
        // The previous goals may still parse after a pause, but are no longer eligible.
        old.run_dir
            .set_flag(crate::rundir::Flag::Pause, "fixture")
            .unwrap();
        let skipped = new.inventory().unwrap();
        assert_eq!(skipped.summary()["comparison"], "unavailable");
        let link = new.mission.game.project.join("unsafe-link");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&exe, &link);
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&exe, &link);
        if linked.is_ok() {
            assert!(new.inventory().is_err());
        }
    }
}
