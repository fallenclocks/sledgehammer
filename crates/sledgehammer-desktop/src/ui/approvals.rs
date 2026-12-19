//! Live file-backed HITL Approval Inbox watcher and two-tier Step 3 UI (`Needs Your Decision`
//! vs. collapsed `Clear & Ready` 1-click batch approval).
//!
//! Uses the same lightweight single-outstanding-poll architecture as [`super::activity::Monitor`],
//! checking `<project>/approvals/` file metadata before parsing JSONL so idle CPU stays near zero.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender},
    time::{Duration, Instant},
};

use eframe::egui::{self, Color32, Context, Frame, RichText, Ui};
use sledgehammer_discover::{
    approvals::{
        load_approval_queue, queue_fingerprint, ApprovalDecision, ApprovalQueueSnapshot,
        ApprovalRequest, QueueFingerprint,
    },
    attest::describe,
    goals::{open_or_init_project, GoalCatalog, GoalStatus},
};

use super::{muted, primary, project_input, semibold, ACCENT, DIM, INK, LINE, TEAL, TINT, WARNING};

const POLL_RATE: Duration = Duration::from_millis(950);
const DEFAULT_BATCH_REASON: &str = "Approved verified Clear & Ready goals";
/// Marker on a request whose meaning no tool-checked semantic road supports.
const CLAIMED_MEANING: &str = "Meaning only claimed";
const CLAIMED_MEANING_HINT: &str = "No tool-checked semantic road (live watchpoint, held-out action trace, registry or engine pack) supports what this goal means. Tool checks found the address; that it means what the goal says rests on the AI's claim.";

/// `true` when no tool-checked semantic road supported the request's meaning when it was
/// queued. Requests queued before attestation existed say nothing, so they count as claimed.
fn meaning_only_claimed(req: &ApprovalRequest) -> bool {
    req.semantic_road_checked != Some(true)
}

fn claimed_meaning_marker(ui: &mut Ui) {
    ui.label(RichText::new(CLAIMED_MEANING).strong().color(WARNING))
        .on_hover_text(CLAIMED_MEANING_HINT);
}

/// The marker on a request the Autopilot's model approved (`sledgehammer.model-approval/1`),
/// and its hover text: who, the run, the tier, the flags and the model's own words.
pub(super) fn model_approval_text(req: &ApprovalRequest) -> Option<(String, String)> {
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
    let marker = if a.waits_for_owner {
        format!("Model approval by {}, waits for you", a.decided_by)
    } else {
        format!("Approved by {}", a.decided_by)
    };
    let hint = format!(
        "The Autopilot's lead model approved this goal in run {} ({} tier). Flags: {flags}. Beliefs: {} Rivals ruled out: {} Reason: {}",
        a.run_id,
        a.tier,
        a.beliefs.join(" "),
        a.rivals_ruled_out.join(" "),
        a.reason
    );
    Some((marker, hint))
}

fn model_approval_marker(ui: &mut Ui, req: &ApprovalRequest) {
    if let Some((marker, hint)) = model_approval_text(req) {
        ui.label(RichText::new(marker).strong().color(TEAL))
            .on_hover_text(hint);
    }
}

struct PollJob {
    generation: u64,
    root: PathBuf,
    last_fp: Option<QueueFingerprint>,
}

struct PollReply {
    generation: u64,
    fp: QueueFingerprint,
    changed: bool,
    queue: Option<Result<ApprovalQueueSnapshot, String>>,
    catalog: Option<GoalCatalog>,
}

/// Action emitted by [`ApprovalInbox::show`] for [`super::goals::GuidedState`] to execute asynchronously.
pub enum InboxAction {
    /// Batch-approve all `HighConfidenceReady` requests with deterministic EXE re-verification.
    ApproveAllClear { reason: String },
    /// Apply one maintainer decision to an individual request.
    DecideOne {
        request_id: String,
        goal_id: String,
        decision: ApprovalDecision,
        reason: String,
        acknowledge_hold: bool,
    },
    /// Jump straight to the goal card in Step 3 (`Goals Board`).
    JumpToGoal(String),
}

/// Live watcher and UI state for `<project>/approvals/` (`requests.jsonl` <-> `decisions.jsonl`).
pub struct ApprovalInbox {
    jobs: SyncSender<PollJob>,
    replies: Receiver<PollReply>,
    root: Option<PathBuf>,
    generation: u64,
    running: bool,
    next_poll: Instant,
    last_fp: Option<QueueFingerprint>,
    queue: Option<ApprovalQueueSnapshot>,
    error: Option<String>,
    pub batch_clear_reason: String,
    pub show_clear_details: bool,
    pub decision_reasons: BTreeMap<String, String>,
    pub hold_acks: BTreeMap<String, bool>,
}

impl ApprovalInbox {
    /// Starts the single background file-metadata poller bound to `ctx`.
    pub fn new(ctx: &Context) -> Self {
        let (jobs, inbox) = mpsc::sync_channel::<PollJob>(1);
        let (outbox, replies) = mpsc::sync_channel::<PollReply>(1);
        let repaint = ctx.clone();

        std::thread::spawn(move || {
            while let Ok(job) = inbox.recv() {
                let reply = match queue_fingerprint(&job.root) {
                    Ok(fp) => {
                        if job.last_fp.as_ref() == Some(&fp) {
                            PollReply {
                                generation: job.generation,
                                fp,
                                changed: false,
                                queue: None,
                                catalog: None,
                            }
                        } else {
                            let queue = load_approval_queue(&job.root);
                            let has_queue_files =
                                fp.requests.0 || fp.decisions.0 || fp.replications.0;
                            let catalog =
                                if has_queue_files && job.root.join("goals.json").is_file() {
                                    open_or_init_project(&job.root).ok().map(|(c, _)| c)
                                } else {
                                    None
                                };
                            PollReply {
                                generation: job.generation,
                                fp,
                                changed: true,
                                queue: Some(queue),
                                catalog,
                            }
                        }
                    }
                    Err(err) => PollReply {
                        generation: job.generation,
                        fp: QueueFingerprint::default(),
                        changed: true,
                        queue: Some(Err(err)),
                        catalog: None,
                    },
                };
                if outbox.send(reply).is_err() {
                    break;
                }
                repaint.request_repaint();
            }
        });

        Self {
            jobs,
            replies,
            root: None,
            generation: 0,
            running: false,
            next_poll: Instant::now(),
            last_fp: None,
            queue: None,
            error: None,
            batch_clear_reason: DEFAULT_BATCH_REASON.to_owned(),
            show_clear_details: false,
            decision_reasons: BTreeMap::new(),
            hold_acks: BTreeMap::new(),
        }
    }

    /// Resets transient watcher state when switching projects or returning to Home.
    pub fn reset(&mut self) {
        self.root = None;
        self.generation = self.generation.wrapping_add(1);
        self.running = false;
        self.next_poll = Instant::now();
        self.last_fp = None;
        self.queue = None;
        self.error = None;
        self.show_clear_details = false;
        self.decision_reasons.clear();
        self.hold_acks.clear();
        if self.batch_clear_reason.trim().is_empty() {
            self.batch_clear_reason = DEFAULT_BATCH_REASON.to_owned();
        }
    }

    /// Forces an immediate reload on the next `poll()` cycle (for example after deciding a request).
    pub fn invalidate(&mut self) {
        self.last_fp = None;
        self.next_poll = Instant::now();
    }

    /// Polls `<project>/approvals/` in the background and returns a freshly loaded [`GoalCatalog`]
    /// whenever on-disk approval files changed.
    pub fn poll(&mut self, ctx: &Context, root: Option<&Path>) -> Option<GoalCatalog> {
        let wanted = root.map(Path::to_path_buf);
        if self.root != wanted {
            self.reset();
            self.root = wanted;
        }

        let mut fresh_catalog = None;
        if let Ok(reply) = self.replies.try_recv() {
            self.running = false;
            if reply.generation == self.generation && reply.changed {
                self.last_fp = Some(reply.fp);
                if let Some(res) = reply.queue {
                    match res {
                        Ok(snap) => {
                            self.queue = Some(snap);
                            self.error = None;
                        }
                        Err(err) => {
                            self.error = Some(err);
                        }
                    }
                }
                fresh_catalog = reply.catalog;
            }
        }

        let Some(ref project_root) = self.root else {
            return fresh_catalog;
        };

        if !self.running && Instant::now() >= self.next_poll {
            let job = PollJob {
                generation: self.generation,
                root: project_root.clone(),
                last_fp: self.last_fp.clone(),
            };
            self.running = self.jobs.try_send(job).is_ok();
            self.next_poll = Instant::now() + POLL_RATE;
        }

        ctx.request_repaint_after(if self.running {
            POLL_RATE
        } else {
            self.next_poll.saturating_duration_since(Instant::now())
        });
        fresh_catalog
    }

    /// Synchronously refreshes the queue snapshot (used in deterministic UI tests).
    #[cfg(test)]
    pub fn refresh_now(&mut self, root: &Path) {
        self.root = Some(root.to_path_buf());
        if let Ok(fp) = queue_fingerprint(root) {
            self.last_fp = Some(fp);
        }
        match load_approval_queue(root) {
            Ok(snap) => {
                self.queue = Some(snap);
                self.error = None;
            }
            Err(err) => {
                self.error = Some(err);
            }
        }
    }

    /// The approvals one Autopilot run's model made, from the queue: `(goal, marker, hover
    /// text, decided)`, with the marker text of the inbox itself.
    pub(super) fn model_approvals_of(&self, run_id: &str) -> Vec<(String, String, String, bool)> {
        let Some(queue) = self.queue.as_ref() else {
            return Vec::new();
        };
        let open = queue
            .pending_needs_decision
            .iter()
            .chain(&queue.pending_clear)
            .map(|r| (r, false));
        let decided = queue.decided.iter().map(|d| (&d.request, true));
        open.chain(decided)
            .filter(|(r, _)| {
                r.model_approval
                    .as_ref()
                    .is_some_and(|a| a.run_id == run_id)
            })
            .filter_map(|(r, done)| {
                let (marker, hint) = model_approval_text(r)?;
                Some((r.goal_id.clone(), marker, hint, done))
            })
            .collect()
    }

    /// Number of escalated requests that genuinely require individual human judgement.
    #[must_use]
    pub fn needs_decision_count(&self) -> usize {
        self.queue
            .as_ref()
            .map_or(0, |q| q.counts.pending_needs_decision)
    }

    /// Renders the two-tier live approval inbox inside Step 3 (`Goals Board`).
    ///
    /// Renders nothing when there are zero pending requests and no read errors so the board stays
    /// uncluttered during normal offline browsing.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        catalog: Option<&GoalCatalog>,
        exe_ready: bool,
        busy: bool,
        synthetic: bool,
    ) -> Option<InboxAction> {
        if synthetic {
            return None;
        }
        if let Some(ref err) = self.error {
            ui.add_space(6.);
            Frame::new()
                .fill(Color32::from_rgb(255, 244, 229))
                .stroke(egui::Stroke::new(1_f32, WARNING))
                .corner_radius(7.)
                .inner_margin(10)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.colored_label(WARNING, format!("Approval queue could not be read: {err}"));
                });
            return None;
        }

        let queue = self.queue.clone()?;
        if queue.pending_needs_decision.is_empty() && queue.pending_clear.is_empty() {
            return None;
        }

        let mut action: Option<InboxAction> = None;

        // 1. Expanded section ONLY for items that still need human judgement after self-replication.
        if !queue.pending_needs_decision.is_empty() {
            ui.add_space(6.);
            Frame::new()
                .fill(Color32::from_rgb(255, 248, 236))
                .stroke(egui::Stroke::new(1.5_f32, WARNING))
                .corner_radius(8.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Needs Your Decision ({})",
                                queue.pending_needs_decision.len()
                            ))
                            .font(semibold(ui, 16.))
                            .color(WARNING),
                        );
                    });
                    muted(
                        ui,
                        "The AI ran autonomous replication checks first and could not settle these alone. Review what it tried and its testing suggestions below.",
                    );
                    ui.add_space(6.);

                    for req in &queue.pending_needs_decision {
                        if let Some(card_action) =
                            self.show_decision_card(ui, req, catalog, exe_ready, busy)
                        {
                            action = Some(card_action);
                        }
                        ui.add_space(6.);
                    }
                });
        }

        // 2. Compact collapsed batch bar for corroborated `HighConfidenceReady` items (zero nag).
        if !queue.pending_clear.is_empty() {
            let n = queue.pending_clear.len();
            ui.add_space(6.);
            Frame::new()
                .fill(TINT)
                .stroke(egui::Stroke::new(1_f32, ACCENT))
                .corner_radius(8.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let claimed = queue
                        .pending_clear
                        .iter()
                        .filter(|req| meaning_only_claimed(req))
                        .count();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Clear & Ready ({n}) -- corroborated & verified"
                            ))
                            .font(semibold(ui, 15.))
                            .color(ACCENT),
                        );
                        if claimed > 0 {
                            ui.label(
                                RichText::new(format!("{claimed} with meaning only claimed"))
                                    .strong()
                                    .color(WARNING),
                            )
                            .on_hover_text(CLAIMED_MEANING_HINT);
                        }
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                let toggle_label = if self.show_clear_details {
                                    "Hide details"
                                } else {
                                    "Show details"
                                };
                                if ui.button(toggle_label).clicked() {
                                    self.show_clear_details = !self.show_clear_details;
                                }
                            },
                        );
                    });
                    muted(
                        ui,
                        "Every item below passed tool-checked multi-road or live corroboration with zero conflicts. Approving re-verifies all signatures against the selected EXE before writing goals.json.",
                    );
                    ui.horizontal_wrapped(|ui| {
                        let lbl = ui.label("Batch approval note");
                        ui.add(
                            project_input(&mut self.batch_clear_reason)
                                .desired_width(290.)
                                .hint_text("Reason recorded on approved goals"),
                        )
                        .labelled_by(lbl.id);
                        let can_approve =
                            !busy && exe_ready && !self.batch_clear_reason.trim().is_empty();
                        if ui
                            .add_enabled_ui(can_approve, |ui| {
                                primary(ui, &format!("Approve All {n} Clear"))
                            })
                            .inner
                            .clicked()
                        {
                            action = Some(InboxAction::ApproveAllClear {
                                reason: self.batch_clear_reason.trim().to_owned(),
                            });
                        }
                        if !can_approve {
                            let why = if busy {
                                "Working in background..."
                            } else if !exe_ready {
                                "Select the game .exe in Goal Detail below first."
                            } else {
                                "Enter a batch approval note to enable."
                            };
                            muted(ui, why);
                        }
                    });

                    if self.show_clear_details {
                        ui.add_space(6.);
                        ui.separator();
                        for req in &queue.pending_clear {
                            ui.horizontal_wrapped(|ui| {
                                let rva = req
                                    .candidate_rva
                                    .map_or_else(|| "unresolved".into(), |r| format!("0x{r:X}"));
                                ui.label(
                                    RichText::new(format!("{} ({})", req.goal_title, req.goal_id))
                                        .strong(),
                                );
                                muted(
                                    ui,
                                    &format!(
                                        "{rva} · {} sig(s) · roads: {}",
                                        req.signatures_count,
                                        req.corroboration_roads.join(", ")
                                    ),
                                );
                                if meaning_only_claimed(req) {
                                    claimed_meaning_marker(ui);
                                }
                                model_approval_marker(ui, req);
                                if ui.small_button("Inspect Goal").clicked() {
                                    action = Some(InboxAction::JumpToGoal(req.goal_id.clone()));
                                }
                            });
                            muted(ui, &format!("  Summary: {}", req.summary));
                        }
                    }
                });
        }

        action
    }

    fn show_decision_card(
        &mut self,
        ui: &mut Ui,
        req: &ApprovalRequest,
        catalog: Option<&GoalCatalog>,
        exe_ready: bool,
        busy: bool,
    ) -> Option<InboxAction> {
        let mut action = None;
        let is_held = catalog
            .and_then(|c| c.get(&req.goal_id))
            .is_some_and(|g| g.status == GoalStatus::Held);

        Frame::new()
            .fill(Color32::WHITE)
            .stroke(egui::Stroke::new(1_f32, LINE))
            .corner_radius(7.)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("{} ({})", req.goal_title, req.goal_id))
                            .font(semibold(ui, 15.))
                            .color(INK),
                    );
                    let rva = req
                        .candidate_rva
                        .map_or_else(|| "unresolved".into(), |r| format!("0x{r:X}"));
                    muted(
                        ui,
                        &format!(
                            "{} · {rva} · {} sig(s) · request {}",
                            req.goal_kind.as_str(),
                            req.signatures_count,
                            req.id
                        ),
                    );
                    if meaning_only_claimed(req) {
                        claimed_meaning_marker(ui);
                    }
                    model_approval_marker(ui, req);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Jump to Goal").clicked() {
                            action = Some(InboxAction::JumpToGoal(req.goal_id.clone()));
                        }
                    });
                });

                ui.label(&req.summary);
                muted(ui, &format!("Counterevidence: {}", req.counterevidence));

                if !req.rival_options.is_empty() {
                    ui.add_space(4.);
                    ui.label(
                        RichText::new("Competing options")
                            .font(semibold(ui, 13.))
                            .color(DIM),
                    );
                    for rival in &req.rival_options {
                        ui.label(format!(
                            "  - 0x{:X} ({}): {}",
                            rival.rva, rival.label, rival.summary
                        ));
                    }
                }

                if !req.replications_tried.is_empty() {
                    ui.add_space(4.);
                    ui.label(
                        RichText::new("What the AI already tried")
                            .font(semibold(ui, 13.))
                            .color(DIM),
                    );
                    for rep in &req.replications_tried {
                        ui.label(format!(
                            "  - [{} -> {}; {}] {}",
                            rep.strategy.as_str(),
                            rep.outcome.as_str(),
                            describe(rep.attestation().as_ref()),
                            rep.summary
                        ));
                    }
                }

                if !req.testing_suggestions.is_empty() {
                    ui.add_space(4.);
                    ui.label(
                        RichText::new("Suggested tests")
                            .font(semibold(ui, 13.))
                            .color(TEAL),
                    );
                    for hint in &req.testing_suggestions {
                        ui.label(format!("  - {hint}"));
                    }
                }

                ui.add_space(6.);
                let note = self.decision_reasons.entry(req.id.clone()).or_default();
                ui.horizontal_wrapped(|ui| {
                    let lbl = ui.label("Decision note");
                    ui.add(project_input(note).desired_width(300.).hint_text(
                        "Reason or instructions for the AI (e.g. Verified live / try watchpoint)",
                    ))
                    .labelled_by(lbl.id);
                });

                let ack_hold = if is_held {
                    let ack = self.hold_acks.entry(req.id.clone()).or_insert(false);
                    ui.checkbox(ack, "Acknowledge prior Hold reason before approving");
                    *ack
                } else {
                    false
                };

                let trimmed_note = note.trim().to_owned();
                let note_ok = trimmed_note.chars().count() >= 3;
                ui.horizontal_wrapped(|ui| {
                    let can_approve = !busy && exe_ready && note_ok && (!is_held || ack_hold);
                    if ui
                        .add_enabled_ui(can_approve, |ui| primary(ui, "Approve Request"))
                        .inner
                        .clicked()
                    {
                        action = Some(InboxAction::DecideOne {
                            request_id: req.id.clone(),
                            goal_id: req.goal_id.clone(),
                            decision: ApprovalDecision::Approved,
                            reason: trimmed_note.clone(),
                            acknowledge_hold: ack_hold,
                        });
                    }
                    if ui
                        .add_enabled_ui(!busy && note_ok, |ui| ui.button("Hold"))
                        .inner
                        .clicked()
                    {
                        action = Some(InboxAction::DecideOne {
                            request_id: req.id.clone(),
                            goal_id: req.goal_id.clone(),
                            decision: ApprovalDecision::Held,
                            reason: trimmed_note.clone(),
                            acknowledge_hold: false,
                        });
                    }
                    if ui
                        .add_enabled_ui(!busy && note_ok, |ui| ui.button("Ask AI to Check Live"))
                        .inner
                        .clicked()
                    {
                        action = Some(InboxAction::DecideOne {
                            request_id: req.id.clone(),
                            goal_id: req.goal_id.clone(),
                            decision: ApprovalDecision::NeedsLiveCheck,
                            reason: trimmed_note.clone(),
                            acknowledge_hold: false,
                        });
                    }
                    if ui
                        .add_enabled_ui(!busy && note_ok, |ui| ui.button("Reject"))
                        .inner
                        .clicked()
                    {
                        action = Some(InboxAction::DecideOne {
                            request_id: req.id.clone(),
                            goal_id: req.goal_id.clone(),
                            decision: ApprovalDecision::Rejected,
                            reason: trimmed_note.clone(),
                            acknowledge_hold: false,
                        });
                    }
                    if !note_ok {
                        muted(ui, "Enter a short note (3+ chars) to decide.");
                    } else if !exe_ready {
                        muted(ui, "Select the game .exe in Goal Detail to enable Approve.");
                    }
                });
            });

        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(semantic_road_checked: Option<bool>) -> ApprovalRequest {
        let mut raw = serde_json::json!({
            "schema": "sledgehammer.approval-request/1",
            "id": "req-1-1",
            "created_ms": 1,
            "goal_id": "core.frame_tick",
            "goal_title": "Frame tick",
            "goal_kind": "function",
            "build": "0f".repeat(32),
            "kind": "approve_goal",
            "tier": "high_confidence_ready",
            "signatures_count": 1,
            "verified_on_build": true,
            "summary": "Fixture request",
            "counterevidence": "Checked the rival helper; it never calls present.",
            "requested_by": "cli",
        });
        if let Some(checked) = semantic_road_checked {
            raw["semantic_road_checked"] = serde_json::json!(checked);
        }
        serde_json::from_value(raw).unwrap()
    }

    #[test]
    fn only_a_tool_checked_semantic_road_clears_the_claimed_meaning_marker() {
        assert!(!meaning_only_claimed(&request(Some(true))));
        assert!(meaning_only_claimed(&request(Some(false))));
        // Queued before attestation existed: nothing says the meaning was checked.
        assert!(meaning_only_claimed(&request(None)));
        assert!(CLAIMED_MEANING.is_ascii() && CLAIMED_MEANING_HINT.is_ascii());
    }

    #[test]
    fn a_model_approval_is_marked_with_its_flags_and_words() {
        assert!(model_approval_text(&request(Some(true))).is_none());
        let mut raw = serde_json::to_value(request(Some(false))).unwrap();
        raw["requested_by"] = serde_json::json!("model:claude-opus-5-5");
        raw["model_approval"] = serde_json::json!({
            "schema": "sledgehammer.model-approval/1",
            "run_id": "run-1",
            "game": "profile:mini-rpg",
            "tier": "contract",
            "decision": "approved",
            "decided_by": "model:claude-opus-5-5",
            "judge_tier": "high_confidence_ready",
            "roads": [],
            "semantic_road_checked": false,
            "beliefs": ["It runs once per frame."],
            "rivals_ruled_out": ["The helper only clears buffers."],
            "reason": "The roads agree on one function.",
            "flags": ["no_tool_checked_semantic_road"],
            "clean_runs": 1,
            "contract_after_clean_runs": 3,
            "waits_for_owner": true,
            "wait_reason": "contract-tier approvals wait for the owner's batch until this game has 3 clean runs; it has 1"
        });
        let req: ApprovalRequest = serde_json::from_value(raw).unwrap();
        let (marker, hint) = model_approval_text(&req).unwrap();
        assert_eq!(
            marker,
            "Model approval by model:claude-opus-5-5, waits for you"
        );
        assert!(hint.contains("run run-1 (contract tier)"), "{hint}");
        assert!(
            hint.contains("Flags: no_tool_checked_semantic_road."),
            "{hint}"
        );
        assert!(hint.contains("The helper only clears buffers."), "{hint}");
    }

    #[test]
    fn the_runs_model_approvals_are_picked_from_the_queue_by_run_id() {
        let model = |id: &str, run: &str| {
            let mut raw = serde_json::to_value(request(Some(false))).unwrap();
            raw["id"] = serde_json::json!(id);
            raw["model_approval"] = serde_json::json!({
                "schema": "sledgehammer.model-approval/1", "run_id": run, "game": "profile:x",
                "tier": "contract", "decision": "approved", "decided_by": "model:m",
                "judge_tier": "high_confidence_ready", "roads": [], "semantic_road_checked": false,
                "beliefs": ["b"], "rivals_ruled_out": ["r"], "reason": "because",
                "flags": [], "clean_runs": 1, "contract_after_clean_runs": 3,
                "waits_for_owner": false
            });
            raw
        };
        let queue = serde_json::json!({
            "build": "0f".repeat(32),
            "counts": serde_json::to_value(sledgehammer_discover::approvals::ApprovalQueueCounts::default()).unwrap(),
            "pending_clear": [model("a", "run-1"), model("b", "run-2"), serde_json::to_value(request(None)).unwrap()],
            "pending_needs_decision": [],
            "stale_requests": [model("c", "run-1")],
            "decided": [],
            "replications": [],
        });
        let mut inbox = ApprovalInbox::new(&Context::default());
        assert!(inbox.model_approvals_of("run-1").is_empty());
        inbox.queue = Some(serde_json::from_value(queue).unwrap());
        let mine = inbox.model_approvals_of("run-1");
        assert_eq!(mine.len(), 1, "stale requests and other runs are left out");
        assert_eq!(mine[0].0, "core.frame_tick");
        assert_eq!(mine[0].1, "Approved by model:m");
        assert!(!mine[0].3);
        assert_eq!(inbox.model_approvals_of("run-2").len(), 1);
        assert!(inbox.model_approvals_of("run-3").is_empty());
    }
}
