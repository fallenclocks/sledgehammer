//! 4-Step Guided Mode shell & Goals Board (PR 6).
//!
//! Keeps guided onboarding (`1. Pick Game` -> `2. Analyze` -> `3. Goals Board` -> `4. Export & Sync`)
//! cleanly modular outside `ui.rs`, while preserving one-click links into the 11 Advanced Inspector
//! views and returning straight back to the same goal.

use std::{
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

use eframe::egui::{self, Color32, Frame, Margin, RichText, Ui};
use sledgehammer_discover::{
    approvals::{batch_approve_clear, decide_approval_request, ApprovalDecision},
    export_bundle::{export_goal_bundle, sanitize_library_name, ExportOptions, ExportReport},
    goals::{
        classify_custom_goal, open_or_init_project, save_to_project, EvidenceStance, Goal,
        GoalCatalog, GoalSource, GoalStatus, StarterPackId,
    },
    goals_ops::synthesize_candidate_signatures,
    model_approval::hold_goal_as_owner,
    naming::file_sha256,
    project::Project,
};
use sledgehammer_scan::PeImage;

use super::{
    eyebrow, muted, primary, project::count, project_input, semibold, ACCENT, CANVAS, DIM, INK,
    LINE, TEAL, TINT, WARNING,
};
use crate::{
    data::{ResultReport, Snapshot, View},
    sync::{self, SyncApplied, SyncPreview, SyncPreviewRequest},
};

struct PendingGuidedTask {
    generation: u64,
    status: Arc<Mutex<String>>,
    rx: mpsc::Receiver<GuidedTaskOutcome>,
}

struct GuidedTaskOutcome {
    catalog: Option<GoalCatalog>,
    export: Option<ExportReport>,
    sync_preview: Option<SyncPreview>,
    sync_applied: Option<SyncApplied>,
    clear_sync_preview: bool,
    clear_approve_draft: bool,
    clear_batch_approve_draft: bool,
    refresh_approvals: bool,
    feedback: Result<String, String>,
}

/// Active step inside Guided Mode for an open project.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuidedStep {
    PickGame,
    Analyze,
    #[default]
    Goals,
    Export,
}

impl GuidedStep {
    pub const ALL: [(Self, &'static str); 4] = [
        (Self::PickGame, "1. Pick Game"),
        (Self::Analyze, "2. Analyze"),
        (Self::Goals, "3. Goals Board"),
        (Self::Export, "4. Export & Sync"),
    ];
}

/// Filter pills for the Goals Board list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StatusFilter {
    #[default]
    All,
    Pending,
    Lead,
    ObservedLive,
    Approved,
    Held,
}

impl StatusFilter {
    const ALL: [(Self, &'static str); 6] = [
        (Self::All, "All"),
        (Self::Pending, "Pending"),
        (Self::Lead, "Lead"),
        (Self::ObservedLive, "Observed Live"),
        (Self::Approved, "Approved"),
        (Self::Held, "Held"),
    ];

    fn matches(self, status: GoalStatus) -> bool {
        match self {
            Self::All => true,
            Self::Pending => status == GoalStatus::Pending,
            Self::Lead => status == GoalStatus::Lead,
            Self::ObservedLive => status == GoalStatus::ObservedLive,
            Self::Approved => status == GoalStatus::Approved,
            Self::Held => status == GoalStatus::Held,
        }
    }
}

/// Action emitted by the Guided Mode UI for [`super::Desktop`] to execute.
pub enum GuidedAction {
    OpenSetup,
    InspectFunction { rva: String, from_goal: String },
    OpenAdvanced(View),
    OpenActivity,
    ReloadProject,
}

/// Persistent UI state for Guided Mode, Goals Board, and Goal Detail actions.
#[derive(Default)]
pub struct GuidedState {
    pub step: GuidedStep,
    pub filter: StatusFilter,
    pub selected_goal: Option<String>,
    pub return_goal: Option<String>,
    pub show_add_custom: bool,
    pub custom_title: String,
    pub custom_desc: String,
    pub exe_input: String,
    pub approve_reason: String,
    pub batch_approve_reason: String,
    pub acknowledge_hold: bool,
    pub hold_reason: String,
    pub export_out_dir: String,
    pub export_library: String,
    pub export_sdk_rs: bool,
    pub export_sdk_h: bool,
    pub export_sign_key: String,
    pub last_export: Option<ExportReport>,
    pub sync_checkout_dir: String,
    pub sync_release: String,
    pub sync_parent_dir: String,
    pub(crate) last_sync_preview: Option<SyncPreview>,
    pub(crate) last_sync_applied: Option<SyncApplied>,
    #[cfg(test)]
    pub(crate) test_sync_checker: Option<PathBuf>,
    pub feedback: Option<Result<String, String>>,
    pub ai: super::ai_bar::AiAssistantBar,
    task_generation: u64,
    pending_task: Option<PendingGuidedTask>,
}

impl GuidedState {
    /// `true` while a background EXE verification, auto-sig, approval, or export job is running.
    pub fn is_busy(&self) -> bool {
        self.pending_task.is_some()
    }

    fn busy_status(&self) -> Option<String> {
        self.pending_task.as_ref().map(|task| {
            task.status
                .lock()
                .map(|s| s.clone())
                .unwrap_or_else(|_| "Working...".into())
        })
    }

    fn spawn_task<F>(&mut self, ctx: &egui::Context, initial_status: impl Into<String>, work: F)
    where
        F: FnOnce(&dyn Fn(String)) -> GuidedTaskOutcome + Send + 'static,
    {
        if self.pending_task.is_some() {
            return;
        }
        let status = Arc::new(Mutex::new(initial_status.into()));
        let status_bg = Arc::clone(&status);
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        let generation = self.task_generation;
        self.feedback = None;
        self.pending_task = Some(PendingGuidedTask {
            generation,
            status,
            rx,
        });
        ctx.request_repaint();

        std::thread::spawn(move || {
            let set_status = |msg: String| {
                if let Ok(mut guard) = status_bg.lock() {
                    *guard = msg;
                }
                repaint.request_repaint();
            };
            let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                work(&set_status)
            })) {
                Ok(out) => out,
                Err(_) => err_outcome("Background task stopped unexpectedly.".into()),
            };
            let _ = tx.send(outcome);
            repaint.request_repaint();
        });
    }

    fn poll_task(
        &mut self,
        ctx: &egui::Context,
        snapshot: &mut Snapshot,
        approvals: &mut super::approvals::ApprovalInbox,
    ) {
        let Some(task) = self.pending_task.as_ref() else {
            return;
        };
        match task.rx.try_recv() {
            Ok(outcome) => {
                let matches_gen = task.generation == self.task_generation;
                self.pending_task = None;
                if matches_gen {
                    if let Some(cat) = outcome.catalog {
                        snapshot.goals = Some(cat);
                        // Any catalog mutation invalidates a previous sync preview.
                        self.last_sync_preview = None;
                    }
                    if let Some(rep) = outcome.export {
                        self.last_export = Some(rep);
                    }
                    if outcome.clear_sync_preview {
                        self.last_sync_preview = None;
                    }
                    if let Some(prev) = outcome.sync_preview {
                        self.last_sync_preview = Some(prev);
                        self.last_sync_applied = None;
                    }
                    if let Some(applied) = outcome.sync_applied {
                        self.last_sync_applied = Some(applied);
                        self.last_sync_preview = None;
                    }
                    if outcome.clear_approve_draft {
                        self.approve_reason.clear();
                        self.acknowledge_hold = false;
                    }
                    if outcome.clear_batch_approve_draft {
                        self.batch_approve_reason.clear();
                    }
                    if outcome.refresh_approvals {
                        approvals.invalidate();
                    }
                    self.feedback = Some(outcome.feedback);
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(80));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending_task = None;
                self.feedback = Some(Err("Background task ended without a result.".into()));
                ctx.request_repaint();
            }
        }
    }

    fn show_busy_banner(&self, ui: &mut Ui) {
        if let Some(status) = self.busy_status() {
            ui.add_space(4.);
            Frame::new()
                .fill(Color32::from_rgb(239, 246, 255))
                .stroke(egui::Stroke::new(1_f32, ACCENT))
                .corner_radius(7.)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(status).font(semibold(ui, 14.)).color(INK));
                    });
                });
            ui.add_space(4.);
        }
    }

    pub fn reset_for_project(&mut self, same_root: bool, snapshot: &Snapshot) {
        if !same_root {
            self.task_generation = self.task_generation.wrapping_add(1);
            self.pending_task = None;
            self.step = if snapshot.goals.is_some() {
                GuidedStep::Goals
            } else {
                GuidedStep::Analyze
            };
            self.filter = StatusFilter::All;
            self.selected_goal = snapshot
                .goals
                .as_ref()
                .and_then(|c| c.goals.first().map(|g| g.id.clone()));
            self.return_goal = None;
            self.show_add_custom = false;
            self.custom_title.clear();
            self.custom_desc.clear();
            self.approve_reason.clear();
            self.batch_approve_reason.clear();
            self.acknowledge_hold = false;
            self.hold_reason.clear();
            self.export_out_dir.clear();
            self.export_library.clear();
            self.export_sdk_rs = false;
            self.export_sdk_h = false;
            self.export_sign_key.clear();
            self.last_export = None;
            self.sync_checkout_dir.clear();
            self.sync_release = "1".into();
            self.sync_parent_dir.clear();
            self.last_sync_preview = None;
            self.last_sync_applied = None;
            self.feedback = None;
            self.ai.reset_for_project();
        } else {
            let keep = self
                .selected_goal
                .as_deref()
                .is_some_and(|id| snapshot.goals.as_ref().is_some_and(|c| c.get(id).is_some()));
            if !keep {
                self.selected_goal = snapshot
                    .goals
                    .as_ref()
                    .and_then(|c| c.goals.first().map(|g| g.id.clone()));
            }
        }
        if !same_root || self.exe_input.trim().is_empty() {
            self.exe_input = snapshot
                .exe_locator
                .as_ref()
                .or(snapshot.suggested_exe.as_ref())
                .map(|p| p.display().to_string())
                .unwrap_or_default();
        }
        if self.sync_release.trim().is_empty() {
            self.sync_release = "1".into();
        }
    }

    /// Selects a goal and clears per-goal decision drafts while keeping the game EXE path.
    pub fn select_goal(&mut self, goal_id: String) {
        self.selected_goal = Some(goal_id);
        self.approve_reason.clear();
        self.hold_reason.clear();
        self.acknowledge_hold = false;
        self.feedback = None;
    }

    /// Renders the 4-step horizontal stepper bar at the top of an open project in Guided Mode.
    pub fn stepper(&mut self, ui: &mut Ui, needs_decision_count: usize) -> Option<GuidedAction> {
        let mut action = None;
        Frame::new()
            .fill(CANVAS)
            .stroke(egui::Stroke::new(1_f32, LINE))
            .corner_radius(8.)
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    for (step, base_label) in GuidedStep::ALL {
                        let active = self.step == step;
                        let label = if step == GuidedStep::Goals && needs_decision_count > 0 {
                            format!("{base_label} ({needs_decision_count})")
                        } else {
                            base_label.to_owned()
                        };
                        let text = RichText::new(label)
                            .font(semibold(ui, 13.))
                            .color(if active { Color32::WHITE } else { INK });
                        let btn = egui::Button::new(text)
                            .fill(if active { TEAL } else { Color32::WHITE })
                            .stroke(egui::Stroke::new(1_f32, if active { ACCENT } else { LINE }))
                            .corner_radius(6.);
                        if ui.add(btn).clicked() {
                            if step == GuidedStep::PickGame {
                                action = Some(GuidedAction::OpenSetup);
                            } else {
                                self.step = step;
                            }
                        }
                    }
                });
            });
        action
    }

    /// Renders the active Guided step body (`Analyze`, `Goals`, or `Export`).
    pub fn show(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &mut Snapshot,
        approvals: &mut super::approvals::ApprovalInbox,
        activity_status: Option<&str>,
        synthetic: bool,
    ) -> Option<GuidedAction> {
        self.poll_task(ui.ctx(), snapshot, approvals);
        let badge = if synthetic {
            0
        } else {
            approvals.needs_decision_count()
        };
        if let Some(action) = self.stepper(ui, badge) {
            return Some(action);
        }
        ui.add_space(10.);
        match self.step {
            GuidedStep::PickGame => Some(GuidedAction::OpenSetup),
            GuidedStep::Analyze => self.show_analyze(ui, root, snapshot, synthetic),
            GuidedStep::Goals => {
                self.show_goals(ui, root, snapshot, approvals, activity_status, synthetic)
            }
            GuidedStep::Export => self.show_export(ui, root, snapshot, synthetic),
        }
    }

    fn show_analyze(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &mut Snapshot,
        synthetic: bool,
    ) -> Option<GuidedAction> {
        let mut action = None;
        let ov = &snapshot.overview;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Step 2 — Analysis Summary").font(semibold(ui, 20.)));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !synthetic && primary(ui, "Analyze Game").clicked() {
                    action = Some(GuidedAction::OpenSetup);
                }
            });
        });
        muted(
            ui,
            "Plain-English snapshot of what Sledgehammer discovered automatically from disk, an optional in-memory harvest, and any imported recordings.",
        );
        ui.add_space(6.);

        let (status_label, status_color) = match &snapshot.report {
            ResultReport::Missing => ("Index only (not published yet)", DIM),
            ResultReport::Invalid(_) => ("Report needs re-analysis", WARNING),
            ResultReport::Current { partial: true, .. } => ("Partial analysis", WARNING),
            ResultReport::Current { .. } => ("Analysis verified", ACCENT),
        };
        ui.horizontal_wrapped(|ui| {
            pill(ui, status_label, status_color);
            if ov.hybrid_harvest {
                pill(ui, "Hybrid (disk + harvest)", TEAL);
            }
        });
        if ov.hybrid_harvest {
            let mut details = vec!["Indexed from a build-verified in-memory harvest".to_owned()];
            if let Some(taken) = &ov.hybrid_harvest_taken {
                details.push(taken.clone());
            }
            if ov.live_registry_entries > 0 {
                details.push(format!(
                    "{} live registry entries",
                    count(ov.live_registry_entries)
                ));
            }
            muted(ui, &details.join("  ·  "));
        }
        for warn in &ov.hazard_warnings {
            ui.colored_label(WARNING, format!("Hazard notice: {warn}"));
        }
        ui.add_space(6.);

        metric_row(
            ui,
            &[
                ("Indexed functions", ov.functions),
                ("RTTI classes", ov.classes),
                ("Static registries", ov.registries),
            ],
        );
        ui.add_space(6.);
        metric_row(
            ui,
            &[
                ("PE API anchors", ov.api_anchors),
                ("Reflection fields", ov.reflection_fields),
                ("Middleware hidden", ov.middleware_hidden),
            ],
        );
        ui.add_space(6.);

        if ov.anchored_leads > 0 || ov.unanchored_hidden > 0 {
            muted(
                ui,
                &format!(
                    "Anchor-outward filter: {} anchored leads surfaced · {} unanchored functions hidden by default.",
                    count(ov.anchored_leads),
                    count(ov.unanchored_hidden),
                ),
            );
        }
        if !ov.api_by_category.is_empty() {
            let breakdown = ov
                .api_by_category
                .iter()
                .map(|(k, v)| format!("{k}: {}", count(*v)))
                .collect::<Vec<_>>()
                .join("  ·  ");
            muted(ui, &format!("API boundary breakdown — {breakdown}"));
        }

        if ov.low_disk_coverage && !ov.hybrid_harvest {
            ui.add_space(8.);
            let live_refusal = super::ai_bar::check_live_probe_refusal(snapshot, &self.exe_input);
            Frame::new()
                .fill(Color32::from_rgb(255, 244, 229))
                .stroke(egui::Stroke::new(1_f32, WARNING))
                .corner_radius(8.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Low readable code coverage on disk")
                            .font(semibold(ui, 15.))
                            .color(WARNING),
                    );
                    let notice = ov.disk_coverage_notice.as_deref().unwrap_or(
                        "Very little readable code was decoded from disk; this game may unpack code in memory. Run a single-boot in-memory harvest (scripts/live-session.ps1 -HarvestOnly) and attach harvest.json in Step 1, subject to engine-pack hazards.",
                    );
                    ui.label(notice);
                    if let Some(refusal) = live_refusal {
                        ui.add_space(4.);
                        ui.colored_label(WARNING, refusal);
                    } else if !synthetic {
                        ui.add_space(4.);
                        if ui.button("Attach in-memory harvest in Step 1").clicked() {
                            action = Some(GuidedAction::OpenSetup);
                        }
                    }
                });
        }

        ui.add_space(10.);
        ui.horizontal_wrapped(|ui| {
            if primary(ui, "Continue to Goals Board ->").clicked() {
                if snapshot.goals.is_none() && !synthetic {
                    match open_or_init_project(root).and_then(|(catalog, _)| {
                        save_to_project(root, &catalog)?;
                        Ok(catalog)
                    }) {
                        Ok(catalog) => snapshot.goals = Some(catalog),
                        Err(e) => self.feedback = Some(Err(e)),
                    }
                }
                self.step = GuidedStep::Goals;
            }
            if ui.button("Open Advanced Overview").clicked() {
                action = Some(GuidedAction::OpenAdvanced(View::Overview));
            }
        });
        action
    }

    fn show_goals(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &mut Snapshot,
        approvals: &mut super::approvals::ApprovalInbox,
        activity_status: Option<&str>,
        synthetic: bool,
    ) -> Option<GuidedAction> {
        let mut action = None;

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Step 3 — Goals Board").font(semibold(ui, 20.)));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Next: Export & Sync ->").clicked() {
                    self.step = GuidedStep::Export;
                }
                if !synthetic && ui.button("Reload goals").clicked() {
                    action = Some(GuidedAction::ReloadProject);
                }
            });
        });
        muted(
            ui,
            "Works completely offline or alongside your AI client (CLI or MCP). Proposals stop at Lead; only you can Approve.",
        );
        ui.add_space(6.);
        if let Some(super::ai_bar::AiBarAction::OpenActivity) = self.ai.show(
            ui,
            root,
            snapshot,
            &self.exe_input,
            activity_status,
            synthetic,
        ) {
            action = Some(GuidedAction::OpenActivity);
        }

        self.show_busy_banner(ui);
        if let Some(msg) = &self.feedback {
            ui.add_space(4.);
            match msg {
                Ok(ok) => {
                    ui.colored_label(ACCENT, ok);
                }
                Err(err) => {
                    ui.colored_label(WARNING, err);
                }
            }
        }
        let busy = self.is_busy();

        let exe_ready = !self.exe_input.trim().is_empty();
        if let Some(inbox_action) =
            approvals.show(ui, snapshot.goals.as_ref(), exe_ready, busy, synthetic)
        {
            match inbox_action {
                super::approvals::InboxAction::ApproveAllClear { reason } => {
                    self.run_inbox_approve_all_clear(ui.ctx(), root, reason);
                }
                super::approvals::InboxAction::DecideOne {
                    request_id,
                    goal_id,
                    decision,
                    reason,
                    acknowledge_hold,
                } => {
                    self.run_inbox_decide_one(
                        ui.ctx(),
                        root,
                        request_id,
                        goal_id,
                        decision,
                        reason,
                        acknowledge_hold,
                    );
                }
                super::approvals::InboxAction::JumpToGoal(goal_id) => {
                    self.select_goal(goal_id);
                }
            }
        }

        if snapshot.goals.is_none() {
            ui.add_space(8.);
            if let Some(problem) = &snapshot.goals_problem {
                ui.label(
                    RichText::new("This project's goals.json cannot be read")
                        .font(semibold(ui, 16.)),
                );
                ui.colored_label(WARNING, problem);
                muted(
                    ui,
                    "Nothing was changed. Restore the file from a backup, or move it out of the project folder to start a new catalog.",
                );
                return action;
            }
            Frame::new()
                .fill(Color32::from_rgb(247, 250, 253))
                .stroke(egui::Stroke::new(1_f32, LINE))
                .corner_radius(8.)
                .inner_margin(14)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("No Goal Catalog initialized for this project yet")
                            .font(semibold(ui, 16.)),
                    );
                    muted(
                        ui,
                        "Initialize a private goals.json starting with the Jackpot Scan pack (and any linked framework wishes), stored only in your local project folder.",
                    );
                    if !synthetic && primary(ui, "Initialize Goals Catalog").clicked() {
                        match open_or_init_project(root) {
                            Ok((mut cat, _)) => {
                                if let Some(profile) = &snapshot.profile {
                                    cat.framework_id = Some(profile.framework_id.clone());
                                    if let Some(dir_path) = &profile.directions {
                                        if let Ok(bytes) =
                                            sledgehammer_discover::offline::read_private_input(
                                                dir_path,
                                            )
                                        {
                                            if let Ok(dirs) =
                                                sledgehammer_discover::run_directions::Directions::parse(
                                                    &bytes,
                                                )
                                            {
                                                cat.import_run_directions(&dirs);
                                            }
                                        }
                                    }
                                }
                                match save_to_project(root, &cat) {
                                    Ok(()) => {
                                        self.selected_goal =
                                            cat.goals.first().map(|g| g.id.clone());
                                        snapshot.goals = Some(cat);
                                        self.feedback = Some(Ok(
                                            "Initialized private goals.json for this project."
                                                .into(),
                                        ));
                                    }
                                    Err(e) => self.feedback = Some(Err(e)),
                                }
                            }
                            Err(e) => self.feedback = Some(Err(e)),
                        }
                    }
                });
            return action;
        }

        // Starter Goal Packs + Custom Goal bar.
        ui.add_space(6.);
        let mut pack_to_add: Option<StarterPackId> = None;
        if let Some(catalog) = &snapshot.goals {
            ui.horizontal_wrapped(|ui| {
                eyebrow(ui, "STARTER PACKS");
                for (pack, label) in [
                    (StarterPackId::Jackpot, "Jackpot Scan"),
                    (StarterPackId::CoreFramework, "Core Framework"),
                    (StarterPackId::RpgStarter, "RPG / Open-World"),
                ] {
                    let enabled = catalog.enabled_packs.contains(&pack);
                    if enabled {
                        pill(ui, &format!("{label} (on)"), ACCENT);
                    } else if !synthetic
                        && ui
                            .add_enabled_ui(!busy, |ui| ui.button(format!("+ {label}")))
                            .inner
                            .clicked()
                    {
                        pack_to_add = Some(pack);
                    }
                }
                if !synthetic
                    && ui
                        .add_enabled_ui(!busy, |ui| ui.button("+ Add Custom Goal"))
                        .inner
                        .clicked()
                {
                    self.show_add_custom = !self.show_add_custom;
                }
            });
        }
        if let Some(pack) = pack_to_add {
            if let Some(catalog) = snapshot.goals.as_mut() {
                let rep = catalog.add_starter_pack(pack);
                match save_to_project(root, catalog) {
                    Ok(()) => {
                        self.last_sync_preview = None;
                        self.feedback = Some(Ok(format!(
                            "Added {} goal(s) from starter pack {}.",
                            rep.added,
                            pack.as_str()
                        )));
                    }
                    Err(e) => self.feedback = Some(Err(e)),
                }
            }
        }

        if self.show_add_custom && !synthetic {
            ui.add_space(4.);
            Frame::new()
                .fill(Color32::from_rgb(247, 250, 253))
                .stroke(egui::Stroke::new(1_f32, LINE))
                .corner_radius(7.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Add a custom plain-English goal").font(semibold(ui, 15.)),
                    );
                    let title_lbl =
                        ui.label("Goal title (e.g. \"Add 5000 gold\" or \"Immortality\")");
                    ui.add(
                        project_input(&mut self.custom_title)
                            .desired_width(f32::INFINITY)
                            .hint_text("What do you want to find or mod?"),
                    )
                    .labelled_by(title_lbl.id);
                    let desc_lbl = ui.label("Description (optional)");
                    ui.add(
                        project_input(&mut self.custom_desc)
                            .desired_width(f32::INFINITY)
                            .hint_text("Optional notes or trigger steps"),
                    )
                    .labelled_by(desc_lbl.id);
                    if !self.custom_title.trim().is_empty() {
                        let (playbook, kind) = classify_custom_goal(
                            self.custom_title.trim(),
                            self.custom_desc.trim(),
                            None,
                        );
                        muted(
                            ui,
                            &format!(
                                "Auto-classified playbook: {} · target kind: {}",
                                playbook.as_str(),
                                kind.as_str()
                            ),
                        );
                    }
                    ui.horizontal_wrapped(|ui| {
                        let can_add = !busy && !self.custom_title.trim().is_empty();
                        if ui
                            .add_enabled_ui(can_add, |ui| primary(ui, "Save custom goal"))
                            .inner
                            .clicked()
                        {
                            if let Some(catalog) = snapshot.goals.as_mut() {
                                match catalog.add_custom_goal(
                                    None,
                                    self.custom_title.trim(),
                                    self.custom_desc.trim(),
                                    None,
                                    None,
                                ) {
                                    Ok(added) => {
                                        let new_id = added.id.clone();
                                        match save_to_project(root, catalog) {
                                            Ok(()) => {
                                                self.select_goal(new_id.clone());
                                                self.custom_title.clear();
                                                self.custom_desc.clear();
                                                self.show_add_custom = false;
                                                self.last_sync_preview = None;
                                                self.feedback = Some(Ok(format!(
                                                    "Added custom goal '{new_id}'."
                                                )));
                                            }
                                            Err(e) => self.feedback = Some(Err(e)),
                                        }
                                    }
                                    Err(e) => self.feedback = Some(Err(e)),
                                }
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_add_custom = false;
                        }
                    });
                });
        }

        // Status filter strip.
        ui.add_space(6.);
        let counts = snapshot.goals.as_ref().map(GoalCatalog::counts);
        ui.horizontal_wrapped(|ui| {
            for (filt, label) in StatusFilter::ALL {
                let n = counts.as_ref().map_or(0, |c| match filt {
                    StatusFilter::All => c.total,
                    StatusFilter::Pending => *c.by_status.get(&GoalStatus::Pending).unwrap_or(&0),
                    StatusFilter::Lead => *c.by_status.get(&GoalStatus::Lead).unwrap_or(&0),
                    StatusFilter::ObservedLive => {
                        *c.by_status.get(&GoalStatus::ObservedLive).unwrap_or(&0)
                    }
                    StatusFilter::Approved => *c.by_status.get(&GoalStatus::Approved).unwrap_or(&0),
                    StatusFilter::Held => *c.by_status.get(&GoalStatus::Held).unwrap_or(&0),
                });
                ui.selectable_value(&mut self.filter, filt, format!("{label} ({n})"));
            }
        });
        ui.separator();

        // 1-click deterministic signature synthesis for unverified Leads with candidate RVAs.
        let unverified_lead_ids: Vec<String> = snapshot
            .goals
            .as_ref()
            .map(|c| {
                c.goals
                    .iter()
                    .filter(|g| {
                        matches!(g.status, GoalStatus::Lead | GoalStatus::ObservedLive)
                            && g.candidate.as_ref().and_then(|cand| cand.rva).is_some()
                            && !c.assess(g).locator_verified_on_build
                    })
                    .map(|g| g.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        if !unverified_lead_ids.is_empty() && !synthetic {
            Frame::new()
                .fill(Color32::from_rgb(245, 249, 255))
                .stroke(egui::Stroke::new(1_f32, LINE))
                .corner_radius(7.)
                .inner_margin(10)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let n = unverified_lead_ids.len();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{n} unverified lead(s) can auto-generate signatures on EXE"
                            ))
                            .font(semibold(ui, 14.)),
                        );
                        let exe_ready = !self.exe_input.trim().is_empty();
                        if ui
                            .add_enabled_ui(!busy && exe_ready, |ui| {
                                ui.button(format!("Auto-sig & verify {n} Lead(s)"))
                            })
                            .inner
                            .clicked()
                        {
                            self.run_batch_auto_sig(ui.ctx(), root, snapshot, &unverified_lead_ids);
                        }
                        if !exe_ready {
                            muted(ui, "Select the game .exe in Goal Detail below first.");
                        } else if busy {
                            muted(ui, "Waiting for background task...");
                        }
                    });
                });
            ui.add_space(6.);
        }

        // Safe batch approval bar: ONLY appears for already-verified, non-Held, conflict-free goals.
        let ready_verified_ids: Vec<String> = snapshot
            .goals
            .as_ref()
            .map(|c| {
                c.goals
                    .iter()
                    .filter(|g| {
                        matches!(g.status, GoalStatus::Lead | GoalStatus::ObservedLive)
                            && c.assess(g).ready_to_approve
                    })
                    .map(|g| g.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        if !ready_verified_ids.is_empty() && !synthetic {
            Frame::new()
                .fill(TINT)
                .stroke(egui::Stroke::new(1_f32, ACCENT))
                .corner_radius(7.)
                .inner_margin(10)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let n = ready_verified_ids.len();
                    ui.label(
                        RichText::new(format!("{n} verified goal(s) ready to approve"))
                            .font(semibold(ui, 14.))
                            .color(ACCENT),
                    );
                    muted(
                        ui,
                        "Re-verifies each eligible locator against the selected EXE before approving. Pending, unverified, contradicted, and Held goals are skipped automatically.",
                    );
                    ui.horizontal_wrapped(|ui| {
                        let lbl = ui.label("Batch reason");
                        ui.add(
                            project_input(&mut self.batch_approve_reason)
                                .desired_width(280.)
                                .hint_text("Shared approval reason (e.g. Verified on current build)"),
                        )
                        .labelled_by(lbl.id);
                        let can_batch = !busy
                            && !self.exe_input.trim().is_empty()
                            && !self.batch_approve_reason.trim().is_empty();
                        if ui
                            .add_enabled_ui(can_batch, |ui| {
                                primary(ui, &format!("Approve {n} Verified"))
                            })
                            .inner
                            .clicked()
                        {
                            self.run_batch_approve_verified(
                                ui.ctx(),
                                root,
                                snapshot,
                                &ready_verified_ids,
                            );
                        }
                        if !can_batch {
                            let why = if busy {
                                "Working in background..."
                            } else if self.exe_input.trim().is_empty() {
                                "Select the game .exe in Goal Detail first."
                            } else {
                                "Enter a shared batch approval reason to enable."
                            };
                            muted(ui, why);
                        }
                    });
                });
            ui.add_space(6.);
        }

        // Goal rows (framework wishes first -> starter packs -> custom, already sorted in GoalCatalog).
        let visible_goals: Vec<(String, String, GoalStatus, String, String)> = snapshot
            .goals
            .as_ref()
            .map(|c| {
                c.goals
                    .iter()
                    .filter(|g| self.filter.matches(g.status))
                    .map(|g| {
                        (
                            g.id.clone(),
                            g.title.clone(),
                            g.status,
                            g.playbook.as_str().to_owned(),
                            source_badge(&g.source),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        if visible_goals.is_empty() {
            muted(ui, "No goals match this filter.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("goals-list")
                .max_height(210.)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (id, title, status, playbook, src) in &visible_goals {
                        let selected = self.selected_goal.as_deref() == Some(id.as_str());
                        let fill = if selected { TINT } else { Color32::WHITE };
                        let stroke = if selected {
                            egui::Stroke::new(1.5_f32, ACCENT)
                        } else {
                            egui::Stroke::new(1_f32, LINE)
                        };
                        Frame::new()
                            .fill(fill)
                            .stroke(stroke)
                            .corner_radius(6.)
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let (badge_label, badge_color) = status_style(*status);
                                    pill(ui, badge_label, badge_color);
                                    if ui
                                        .button(RichText::new(format!("{title} ({id})")).strong())
                                        .clicked()
                                        && self.selected_goal.as_deref() != Some(id.as_str())
                                    {
                                        self.select_goal(id.clone());
                                    }
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            muted(ui, &format!("{src} · {playbook}"));
                                        },
                                    );
                                });
                            });
                    }
                });
        }

        // Goal Detail pane for the selected goal.
        if let Some(selected_id) = self.selected_goal.clone() {
            let goal_and_assess = snapshot.goals.as_ref().and_then(|cat| {
                let g = cat.get(&selected_id)?.clone();
                let a = cat.assess(&g);
                Some((g, a))
            });
            if let Some((goal, assess)) = goal_and_assess {
                ui.add_space(10.);
                ui.separator();
                if let Some(detail_action) =
                    self.show_goal_detail(ui, root, snapshot, &goal, &assess, synthetic)
                {
                    action = Some(detail_action);
                }
            }
        }

        action
    }

    fn show_goal_detail(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &mut Snapshot,
        goal: &Goal,
        assess: &sledgehammer_discover::goals::GoalAssessment,
        synthetic: bool,
    ) -> Option<GuidedAction> {
        let mut action = None;
        Frame::new()
            .fill(Color32::from_rgb(247, 250, 253))
            .stroke(egui::Stroke::new(1_f32, LINE))
            .corner_radius(8.)
            .inner_margin(14)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let (badge, color) = status_style(goal.status);
                    pill(ui, badge, color);
                    ui.label(
                        RichText::new(format!("{}  ({})", goal.title, goal.id))
                            .font(semibold(ui, 17.)),
                    );
                });
                if !goal.description.is_empty() {
                    muted(ui, &goal.description);
                }
                muted(
                    ui,
                    &format!(
                        "Domain: {} · Target: {} · Playbook: {}",
                        goal.domain,
                        goal.kind.as_str(),
                        goal.playbook.as_str()
                    ),
                );
                if let Some(reason) = &goal.hold_reason {
                    ui.colored_label(WARNING, format!("Held reason: {reason}"));
                }

                // Candidate locator summary.
                ui.add_space(6.);
                eyebrow(ui, "CANDIDATE LOCATOR");
                if let Some(cand) = &goal.candidate {
                    let rva_text = cand
                        .rva
                        .map_or_else(|| "unresolved".into(), |r| format!("0x{r:X}"));
                    let verified = if assess.locator_verified_on_build {
                        "Verified on current build"
                    } else {
                        "Not yet verified on current build"
                    };
                    ui.label(format!(
                        "RVA/Offset: {rva_text} · {} signature(s) · {verified}",
                        cand.signatures.len()
                    ));
                    for err in &cand.verification_errors {
                        ui.colored_label(WARNING, format!("Verification error: {err}"));
                    }
                } else {
                    muted(ui, "No candidate locator attached yet.");
                }

                // Supporting & contradictory evidence with clickable source links back to Evidence.
                ui.add_space(6.);
                eyebrow(ui, "EVIDENCE & CITATIONS");
                if goal.evidence.is_empty() {
                    muted(ui, "No supporting or contradictory evidence recorded yet.");
                } else {
                    for ev in &goal.evidence {
                        ui.horizontal_wrapped(|ui| {
                            let stance_tag = match ev.stance {
                                EvidenceStance::Supporting => ("Supporting", ACCENT),
                                EvidenceStance::Contradictory => ("Contradictory", WARNING),
                            };
                            pill(ui, stance_tag.0, stance_tag.1);
                            if ev.stale {
                                pill(ui, "Stale", WARNING);
                            }
                            ui.label(&ev.summary);
                            if let Some(rva) = extract_fn_rva(&ev.source_ref) {
                                if ui
                                    .button(format!("Inspect {rva} in Evidence"))
                                    .clicked()
                                {
                                    action = Some(GuidedAction::InspectFunction {
                                        rva,
                                        from_goal: goal.id.clone(),
                                    });
                                }
                            } else {
                                muted(ui, &ev.source_ref);
                            }
                        });
                    }
                }

                // Missing evidence & next check.
                ui.add_space(6.);
                eyebrow(ui, "NEXT CHECK");
                ui.label(&assess.next_check);
                for missing in &assess.missing_evidence {
                    muted(ui, &format!("• Missing: {missing}"));
                }

                // Maintainer Approve / Hold controls (fail-closed).
                if !synthetic {
                    let busy = self.is_busy();
                    ui.add_space(8.);
                    ui.separator();
                    eyebrow(ui, "MAINTAINER DECISION");
                    crate::ui::path_input(
                        ui,
                        "Game executable (for deterministic verification & approval)",
                        &mut self.exe_input,
                        false,
                        "Path to the exact game .exe matching this build",
                        4096,
                    );
                    ui.horizontal_wrapped(|ui| {
                        let has_cand = goal.candidate.is_some();
                        let has_rva = goal.candidate.as_ref().and_then(|c| c.rva).is_some();
                        let exe_ready = !self.exe_input.trim().is_empty();
                        if ui
                            .add_enabled_ui(!busy && has_rva && exe_ready, |ui| {
                                ui.button("Auto-generate & verify signature")
                            })
                            .inner
                            .clicked()
                        {
                            self.run_auto_sig(ui.ctx(), root, snapshot, &goal.id);
                        }
                        if ui
                            .add_enabled_ui(!busy && has_cand && exe_ready, |ui| {
                                ui.button("Verify candidate on EXE")
                            })
                            .inner
                            .clicked()
                        {
                            self.run_verify(ui.ctx(), root, snapshot, &goal.id);
                        }
                        if busy {
                            muted(ui, "Working in background...");
                        }
                    });

                    let approve_lbl = ui.label("Approval reason");
                    ui.add(
                        project_input(&mut self.approve_reason)
                            .desired_width(f32::INFINITY)
                            .hint_text("Why this locator is verified and ready to ship"),
                    )
                    .labelled_by(approve_lbl.id);
                    if goal.status == GoalStatus::Held {
                        ui.checkbox(
                            &mut self.acknowledge_hold,
                            "I reviewed the hold reason above and intentionally approve reopening this goal",
                        );
                    }
                    let can_approve = !busy
                        && goal.candidate.is_some()
                        && !self.exe_input.trim().is_empty()
                        && !self.approve_reason.trim().is_empty()
                        && (goal.status != GoalStatus::Held || self.acknowledge_hold);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(can_approve, |ui| primary(ui, "Approve goal"))
                            .inner
                            .clicked()
                        {
                            self.run_approve(ui.ctx(), root, snapshot, &goal.id);
                        }
                        if !can_approve {
                            let why = if busy {
                                "Working in background..."
                            } else if goal.candidate.is_none() {
                                "Needs a candidate address/signature first (attach a Lead via AI or live session)."
                            } else if self.exe_input.trim().is_empty() {
                                "Select the game .exe above to verify before approving."
                            } else if goal.status == GoalStatus::Held && !self.acknowledge_hold {
                                "Check the hold acknowledgement box above to reopen."
                            } else {
                                "Enter an approval reason above to enable."
                            };
                            muted(ui, why);
                        }
                    });

                    ui.add_space(6.);
                    let hold_lbl = ui.label("Put on Hold (reason)");
                    ui.add(
                        project_input(&mut self.hold_reason)
                            .desired_width(f32::INFINITY)
                            .hint_text("Conflict, ambiguity, or waiting for live proof"),
                    )
                    .labelled_by(hold_lbl.id);
                    let can_hold = !busy && !self.hold_reason.trim().is_empty();
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(can_hold, |ui| ui.button("Hold goal"))
                            .inner
                            .clicked()
                        {
                            self.run_hold(root, snapshot, &goal.id);
                        }
                        if !can_hold {
                            let why = if busy {
                                "Working in background..."
                            } else {
                                "Enter a hold reason above to mark this goal Held."
                            };
                            muted(ui, why);
                        }
                    });
                }
            });
        action
    }

    fn run_verify(&mut self, ctx: &egui::Context, root: &Path, snapshot: &Snapshot, goal_id: &str) {
        let Some(mut catalog) = snapshot.goals.clone() else {
            return;
        };
        let root = root.to_path_buf();
        let exe_path = PathBuf::from(self.exe_input.trim().trim_matches('"'));
        let goal_id = goal_id.to_owned();
        let exe_name = exe_display_name(&exe_path);

        self.spawn_task(
            ctx,
            format!("Reading {exe_name} to verify '{goal_id}'..."),
            move |set_status| {
                let bytes = match std::fs::read(&exe_path) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                set_status(format!("Hashing & verifying '{goal_id}' on {exe_name}..."));
                let build = file_sha256(&bytes);
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                match catalog.verify_goal(&goal_id, &img, &build) {
                    Ok(res) => {
                        if let Err(e) = save_to_project(&root, &catalog) {
                            err_outcome(e)
                        } else if res.ok {
                            GuidedTaskOutcome {
                                catalog: Some(catalog),
                                ..ok_outcome(format!(
                                    "Verified '{goal_id}' uniquely on build {}.",
                                    &build[..8]
                                ))
                            }
                        } else {
                            GuidedTaskOutcome {
                                catalog: Some(catalog),
                                ..err_outcome(format!(
                                    "Verification failed for '{goal_id}': {}",
                                    res.errors.join("; ")
                                ))
                            }
                        }
                    }
                    Err(e) => err_outcome(e),
                }
            },
        );
    }

    fn run_approve(
        &mut self,
        ctx: &egui::Context,
        root: &Path,
        snapshot: &Snapshot,
        goal_id: &str,
    ) {
        let Some(mut catalog) = snapshot.goals.clone() else {
            return;
        };
        let root = root.to_path_buf();
        let exe_path = PathBuf::from(self.exe_input.trim().trim_matches('"'));
        let goal_id = goal_id.to_owned();
        let reason = self.approve_reason.trim().to_owned();
        let acknowledge_hold = self.acknowledge_hold;
        let exe_name = exe_display_name(&exe_path);

        self.spawn_task(
            ctx,
            format!("Reading {exe_name} to verify & approve '{goal_id}'..."),
            move |set_status| {
                let bytes = match std::fs::read(&exe_path) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                set_status(format!("Verifying & approving '{goal_id}'..."));
                let build = file_sha256(&bytes);
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                match catalog.approve_goal(&goal_id, &reason, acknowledge_hold, &img, &build) {
                    Ok(_) => match save_to_project(&root, &catalog) {
                        Ok(()) => GuidedTaskOutcome {
                            catalog: Some(catalog),
                            clear_approve_draft: true,
                            ..ok_outcome(format!("Approved '{goal_id}'."))
                        },
                        Err(e) => err_outcome(e),
                    },
                    Err(e) => err_outcome(e),
                }
            },
        );
    }

    fn run_hold(&mut self, root: &Path, snapshot: &mut Snapshot, goal_id: &str) {
        if let Some(catalog) = snapshot.goals.as_mut() {
            // A hold of a goal the model approved, or asked to approve, is also the owner's
            // decision on that approval, dated in the queue.
            match hold_goal_as_owner(root, catalog, goal_id, self.hold_reason.trim(), "desktop") {
                Ok(decision) => {
                    self.hold_reason.clear();
                    self.acknowledge_hold = false;
                    self.last_sync_preview = None;
                    self.feedback = Some(Ok(match decision {
                        Some(d) => format!(
                            "Marked '{goal_id}' as Held and took back the model's approval (request {}).",
                            d.request_id
                        ),
                        None => format!("Marked '{goal_id}' as Held."),
                    }));
                }
                Err(e) => self.feedback = Some(Err(e)),
            }
        }
    }

    fn run_batch_approve_verified(
        &mut self,
        ctx: &egui::Context,
        root: &Path,
        snapshot: &Snapshot,
        eligible_ids: &[String],
    ) {
        let reason = self.batch_approve_reason.trim().to_owned();
        if reason.is_empty() {
            self.feedback = Some(Err("Enter a shared batch approval reason first.".into()));
            return;
        }
        let Some(mut catalog) = snapshot.goals.clone() else {
            return;
        };
        let root = root.to_path_buf();
        let exe_path = PathBuf::from(self.exe_input.trim().trim_matches('"'));
        let ids = eligible_ids.to_vec();
        let total = ids.len();
        let exe_name = exe_display_name(&exe_path);

        self.spawn_task(
            ctx,
            format!("Reading {exe_name} to approve {total} verified goal(s)..."),
            move |set_status| {
                let bytes = match std::fs::read(&exe_path) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                set_status(format!("Hashing & parsing {exe_name}..."));
                let build = file_sha256(&bytes);
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                let mut approved = 0usize;
                let mut skipped = 0usize;
                for (idx, id) in ids.iter().enumerate() {
                    set_status(format!(
                        "Verifying & approving {}/{total} ({id})...",
                        idx + 1
                    ));
                    // Never pass acknowledge_hold=true in a batch; Held goals always require individual review.
                    let is_non_held_ready = catalog.get(id).is_some_and(|g| {
                        matches!(g.status, GoalStatus::Lead | GoalStatus::ObservedLive)
                            && catalog.assess(g).ready_to_approve
                    });
                    if !is_non_held_ready {
                        skipped += 1;
                        continue;
                    }
                    match catalog.approve_goal(id, &reason, false, &img, &build) {
                        Ok(_) => approved += 1,
                        Err(_) => skipped += 1,
                    }
                }
                if approved > 0 {
                    match save_to_project(&root, &catalog) {
                        Ok(()) => GuidedTaskOutcome {
                            catalog: Some(catalog),
                            clear_batch_approve_draft: true,
                            ..ok_outcome(format!(
                                "Approved {approved} verified goal(s) ({skipped} skipped)."
                            ))
                        },
                        Err(e) => err_outcome(e),
                    }
                } else {
                    err_outcome(format!(
                        "No goals approved ({skipped} skipped — verify locators against the exact build first)."
                    ))
                }
            },
        );
    }

    fn run_auto_sig(
        &mut self,
        ctx: &egui::Context,
        root: &Path,
        snapshot: &Snapshot,
        goal_id: &str,
    ) {
        let Some(mut catalog) = snapshot.goals.clone() else {
            return;
        };
        let root = root.to_path_buf();
        let exe_path = PathBuf::from(self.exe_input.trim().trim_matches('"'));
        let goal_id = goal_id.to_owned();
        let exe_name = exe_display_name(&exe_path);

        self.spawn_task(
            ctx,
            format!("Reading {exe_name} for '{goal_id}'..."),
            move |set_status| {
                let bytes = match std::fs::read(&exe_path) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                set_status(format!("Hashing & parsing {exe_name}..."));
                let build = file_sha256(&bytes);
                if build != catalog.build {
                    return err_outcome(format!(
                        "EXE build {} does not match project build {}.",
                        &build[..8],
                        &catalog.build[..8]
                    ));
                }
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                set_status("Loading cached project index...".into());
                let index = Project::open(&root)
                    .ok()
                    .and_then(|p| p.main_index(&root).ok());
                set_status(format!(
                    "Auto-generating & verifying signature for '{goal_id}'..."
                ));
                let Some(goal_snapshot) = catalog.get(&goal_id).cloned() else {
                    return err_outcome(format!("Unknown goal '{goal_id}'."));
                };
                let Some(cand_snapshot) = goal_snapshot.candidate.as_ref() else {
                    return err_outcome(format!("Goal '{goal_id}' has no candidate attached."));
                };
                let Some(target_rva) = cand_snapshot.rva else {
                    return err_outcome(format!("Goal '{goal_id}' has no RVA/offset yet."));
                };
                match synthesize_candidate_signatures(
                    &img,
                    index.as_ref(),
                    cand_snapshot.kind,
                    target_rva,
                    cand_snapshot.fn_rva,
                    &goal_snapshot.evidence,
                    &cand_snapshot.signatures,
                ) {
                    Ok(synthesized) => {
                        let count = synthesized.len();
                        if let Some(goal_mut) = catalog.get_mut(&goal_id) {
                            if let Some(cand_mut) = goal_mut.candidate.as_mut() {
                                cand_mut.signatures = synthesized;
                            }
                        }
                        match catalog.verify_goal(&goal_id, &img, &build) {
                            Ok(res) => {
                                if let Err(e) = save_to_project(&root, &catalog) {
                                    err_outcome(e)
                                } else if res.ok {
                                    GuidedTaskOutcome {
                                        catalog: Some(catalog),
                                        ..ok_outcome(format!(
                                            "Synthesized {count} signature(s) and verified '{goal_id}' on build {}.",
                                            &build[..8]
                                        ))
                                    }
                                } else {
                                    GuidedTaskOutcome {
                                        catalog: Some(catalog),
                                        ..err_outcome(format!(
                                            "Synthesized {count} signature(s) but verification failed for '{goal_id}': {}",
                                            res.errors.join("; ")
                                        ))
                                    }
                                }
                            }
                            Err(e) => err_outcome(e),
                        }
                    }
                    Err(e) => err_outcome(e),
                }
            },
        );
    }

    fn run_batch_auto_sig(
        &mut self,
        ctx: &egui::Context,
        root: &Path,
        snapshot: &Snapshot,
        goal_ids: &[String],
    ) {
        let Some(mut catalog) = snapshot.goals.clone() else {
            return;
        };
        let root = root.to_path_buf();
        let exe_path = PathBuf::from(self.exe_input.trim().trim_matches('"'));
        let ids = goal_ids.to_vec();
        let total = ids.len();
        let exe_name = exe_display_name(&exe_path);

        self.spawn_task(
            ctx,
            format!("Reading {exe_name} to auto-generate signatures for {total} lead(s)..."),
            move |set_status| {
                let bytes = match std::fs::read(&exe_path) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                set_status(format!("Hashing & parsing {exe_name}..."));
                let build = file_sha256(&bytes);
                if build != catalog.build {
                    return err_outcome(format!(
                        "EXE build {} does not match project build {}.",
                        &build[..8],
                        &catalog.build[..8]
                    ));
                }
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                set_status("Loading cached project index...".into());
                let index = Project::open(&root)
                    .ok()
                    .and_then(|p| p.main_index(&root).ok());

                let mut verified = 0usize;
                let mut failed = 0usize;
                for (idx, id) in ids.iter().enumerate() {
                    set_status(format!(
                        "Auto-generating & verifying signature {}/{total} ({id})...",
                        idx + 1
                    ));
                    let Some(goal_snapshot) = catalog.get(id).cloned() else {
                        continue;
                    };
                    let Some(cand_snapshot) = goal_snapshot.candidate.as_ref() else {
                        continue;
                    };
                    let Some(target_rva) = cand_snapshot.rva else {
                        continue;
                    };
                    match synthesize_candidate_signatures(
                        &img,
                        index.as_ref(),
                        cand_snapshot.kind,
                        target_rva,
                        cand_snapshot.fn_rva,
                        &goal_snapshot.evidence,
                        &cand_snapshot.signatures,
                    ) {
                        Ok(synthesized) => {
                            if let Some(goal_mut) = catalog.get_mut(id) {
                                if let Some(cand_mut) = goal_mut.candidate.as_mut() {
                                    cand_mut.signatures = synthesized;
                                }
                            }
                            if catalog.verify_goal(id, &img, &build).is_ok_and(|res| res.ok) {
                                verified += 1;
                            } else {
                                failed += 1;
                            }
                        }
                        Err(_) => failed += 1,
                    }
                }
                match save_to_project(&root, &catalog) {
                    Ok(()) if verified > 0 => GuidedTaskOutcome {
                        catalog: Some(catalog),
                        ..ok_outcome(format!(
                            "Auto-generated signatures and verified {verified} lead(s) ({failed} failed) on build {}.",
                            &build[..8]
                        ))
                    },
                    Ok(()) => GuidedTaskOutcome {
                        catalog: Some(catalog),
                        ..err_outcome(format!(
                            "Could not auto-verify any leads ({failed} failed)."
                        ))
                    },
                    Err(e) => err_outcome(e),
                }
            },
        );
    }

    fn run_inbox_approve_all_clear(&mut self, ctx: &egui::Context, root: &Path, reason: String) {
        let exe_trimmed = self.exe_input.trim().trim_matches('"').to_owned();
        if exe_trimmed.is_empty() {
            self.feedback = Some(Err(
                "Select the game executable matching this build first.".into()
            ));
            return;
        }
        let root = root.to_path_buf();
        self.spawn_task(
            ctx,
            "Re-verifying Clear & Ready requests against EXE and approving...",
            move |set_status| {
                set_status("Reading game executable for deterministic re-verification...".into());
                let bytes = match std::fs::read(&exe_trimmed) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                let build = file_sha256(&bytes);
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                set_status("Re-judging and approving Clear & Ready batch...".into());
                match batch_approve_clear(&root, None, &reason, &img, &build, "desktop") {
                    Ok((report, catalog)) => {
                        let approved = report.approved.len();
                        let skipped = report.skipped.len();
                        let msg = if approved > 0 {
                            format!(
                                "Approved {approved} Clear & Ready request(s) ({skipped} skipped) on build {}.",
                                &build[..8]
                            )
                        } else {
                            format!(
                                "No Clear & Ready requests were approved ({skipped} skipped)."
                            )
                        };
                        GuidedTaskOutcome {
                            catalog: Some(catalog),
                            refresh_approvals: true,
                            ..if approved > 0 {
                                ok_outcome(msg)
                            } else {
                                err_outcome(msg)
                            }
                        }
                    }
                    Err(e) => err_outcome(format!("Batch approval failed: {e}")),
                }
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn run_inbox_decide_one(
        &mut self,
        ctx: &egui::Context,
        root: &Path,
        request_id: String,
        goal_id: String,
        decision: ApprovalDecision,
        reason: String,
        acknowledge_hold: bool,
    ) {
        let exe_trimmed = self.exe_input.trim().trim_matches('"').to_owned();
        if decision == ApprovalDecision::Approved && exe_trimmed.is_empty() {
            self.feedback = Some(Err(
                "Select the game executable matching this build before approving.".into(),
            ));
            return;
        }
        let root = root.to_path_buf();
        let status_label = match decision {
            ApprovalDecision::Approved => {
                format!("Re-verifying '{goal_id}' on EXE and approving request...")
            }
            ApprovalDecision::Held => format!("Placing '{goal_id}' on Hold..."),
            ApprovalDecision::NeedsLiveCheck => {
                format!("Sending '{goal_id}' back for live verification...")
            }
            ApprovalDecision::Rejected => format!("Recording rejection for '{goal_id}'..."),
        };
        self.spawn_task(ctx, status_label, move |_set_status| {
            let outcome = if decision == ApprovalDecision::Approved {
                let bytes = match std::fs::read(&exe_trimmed) {
                    Ok(b) => b,
                    Err(e) => return err_outcome(format!("Could not read EXE: {e}")),
                };
                let build = file_sha256(&bytes);
                let img = match PeImage::from_file_bytes(&bytes) {
                    Ok(img) => img,
                    Err(e) => return err_outcome(format!("Invalid PE executable: {e}")),
                };
                decide_approval_request(
                    &root,
                    &request_id,
                    decision,
                    &reason,
                    acknowledge_hold,
                    Some((&img, &build)),
                    "desktop",
                )
            } else {
                decide_approval_request(
                    &root,
                    &request_id,
                    decision,
                    &reason,
                    acknowledge_hold,
                    None,
                    "desktop",
                )
            };
            match outcome {
                Ok((rec, catalog)) => GuidedTaskOutcome {
                    catalog: Some(catalog),
                    refresh_approvals: true,
                    ..ok_outcome(format!(
                        "Recorded '{}' for '{}' (request {}).",
                        rec.decision.as_str(),
                        rec.goal_id,
                        rec.request_id
                    ))
                },
                Err(e) => err_outcome(format!("Decision failed: {e}")),
            }
        });
    }

    fn run_export_bundle(&mut self, ctx: &egui::Context, root: &Path) {
        let out_trimmed = self.export_out_dir.trim().trim_matches('"');
        if out_trimmed.is_empty() {
            self.feedback = Some(Err("Choose an export output folder first.".into()));
            return;
        }
        let exe_trimmed = self.exe_input.trim().trim_matches('"');
        let exe_path = (!exe_trimmed.is_empty()).then(|| PathBuf::from(exe_trimmed));
        let lib_trimmed = self.export_library.trim();
        let library = (!lib_trimmed.is_empty()).then(|| lib_trimmed.to_owned());
        let key_trimmed = self.export_sign_key.trim().trim_matches('"');
        let sign_key_path = (!key_trimmed.is_empty()).then(|| PathBuf::from(key_trimmed));

        let opts = ExportOptions {
            project_dir: root.to_path_buf(),
            out_dir: PathBuf::from(out_trimmed),
            exe_path,
            library,
            release: 1,
            parent_package_dir: None,
            include_sdk_rs: self.export_sdk_rs,
            include_sdk_h: self.export_sdk_h,
            sign_key_path,
        };
        let label = if opts.exe_path.is_some() {
            "Re-verifying bindings on EXE and exporting portable bundle..."
        } else {
            "Exporting verified portable bundle..."
        };
        self.spawn_task(ctx, label, move |_set_status| {
            match export_goal_bundle(&opts) {
                Ok(report) => GuidedTaskOutcome {
                    export: Some(report.clone()),
                    ..ok_outcome(format!(
                        "Exported '{}' ({} approved, {} held) to {}.",
                        report.library, report.approved_count, report.held_count, report.out_dir
                    ))
                },
                Err(e) => err_outcome(format!("Export failed: {e}")),
            }
        });
    }

    fn run_sync_preview(&mut self, ctx: &egui::Context, root: &Path, snapshot: &Snapshot) {
        let Some(profile) = snapshot.profile.clone() else {
            self.feedback = Some(Err(
                "Open a framework profile to preview framework sync.".into()
            ));
            return;
        };
        let checkout_trimmed = self.sync_checkout_dir.trim().trim_matches('"');
        if checkout_trimmed.is_empty() {
            self.feedback = Some(Err(
                "Select the linked framework git checkout folder first.".into(),
            ));
            return;
        }
        let exe_trimmed = self.exe_input.trim().trim_matches('"');
        if exe_trimmed.is_empty() {
            self.feedback = Some(Err(
                "Select the game executable matching this build first.".into()
            ));
            return;
        }
        let release: u32 = match self.sync_release.trim().parse::<u32>() {
            Ok(n) if n >= 1 => n,
            _ => {
                self.feedback = Some(Err(
                    "Release number must be a positive integer (>= 1).".into()
                ));
                return;
            }
        };
        let parent_trimmed = self.sync_parent_dir.trim().trim_matches('"');
        let parent_package_dir =
            (!parent_trimmed.is_empty()).then(|| PathBuf::from(parent_trimmed));

        let req = SyncPreviewRequest {
            project_root: root.to_path_buf(),
            exe_path: PathBuf::from(exe_trimmed),
            checkout_root: PathBuf::from(checkout_trimmed),
            profile: profile.clone(),
            release,
            parent_package_dir,
        };
        let fw_name = profile.framework_name.clone();
        #[cfg(test)]
        let test_checker = self.test_sync_checker.clone();

        self.spawn_task(
            ctx,
            format!("Staging verified package & running {fw_name} read-only sync preview..."),
            move |set_status| {
                set_status(format!(
                    "Running {fw_name} sync-preview and verifying candidate SHA-256..."
                ));
                #[cfg(test)]
                let result = if let Some(checker) = test_checker {
                    let cwd = checker.parent().unwrap_or(Path::new(".")).to_path_buf();
                    sync::preview_sync_with_checker(&req, &checker, &cwd, || Ok(()))
                } else {
                    sync::preview_sync(&req)
                };
                #[cfg(not(test))]
                let result = sync::preview_sync(&req);

                match result {
                    Ok(preview) => {
                        let summary = format!(
                            "Verified read-only sync preview for {} r{}: {} added, {} moved, {} restored, {} held. Ready to commit to {}.",
                            preview.library,
                            preview.release,
                            preview.diff.added.len(),
                            preview.diff.moved.len(),
                            preview.diff.restored.len(),
                            preview.diff.held.len(),
                            preview.branch_name,
                        );
                        GuidedTaskOutcome {
                            sync_preview: Some(preview),
                            ..ok_outcome(summary)
                        }
                    }
                    Err(e) => GuidedTaskOutcome {
                        clear_sync_preview: true,
                        ..err_outcome(format!("Sync preview failed: {e}"))
                    },
                }
            },
        );
    }

    fn run_sync_apply(&mut self, ctx: &egui::Context, root: &Path) {
        let Some(preview) = self.last_sync_preview.clone() else {
            self.feedback = Some(Err("Run Preview Framework Sync first.".into()));
            return;
        };
        let root = root.to_path_buf();
        let branch = preview.branch_name.clone();
        self.spawn_task(
            ctx,
            format!("Creating branch '{branch}' and committing verified table..."),
            move |_set_status| match sync::apply_sync(&root, &preview) {
                Ok(applied) => {
                    let short_sha = &applied.commit_sha[..applied.commit_sha.len().min(10)];
                    GuidedTaskOutcome {
                        sync_applied: Some(applied.clone()),
                        ..ok_outcome(format!(
                            "Committed {} to new local branch '{}' ({short_sha}). Main branch was not modified.",
                            applied.table_path, applied.branch
                        ))
                    }
                }
                Err(e) => err_outcome(format!("Framework sync commit failed: {e}")),
            },
        );
    }

    fn show_export(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &Snapshot,
        synthetic: bool,
    ) -> Option<GuidedAction> {
        let mut action = None;
        ui.label(RichText::new("Step 4 — Export & Sync").font(semibold(ui, 20.)));
        muted(
            ui,
            "Exports only Approved bindings and Held tombstones into a verified portable bundle (dist/package/ safe to ship, dev/ private). Pending, Lead, and Observed Live goals are excluded automatically.",
        );
        ui.add_space(8.);

        self.show_busy_banner(ui);
        if let Some(msg) = &self.feedback {
            match msg {
                Ok(ok) => {
                    ui.colored_label(ACCENT, ok);
                }
                Err(err) => {
                    ui.colored_label(WARNING, err);
                }
            }
            ui.add_space(4.);
        }
        let busy = self.is_busy();

        let Some(catalog) = &snapshot.goals else {
            muted(
                ui,
                "Initialize your Goal Catalog in Step 3 before exporting a bundle.",
            );
            if ui.button("<- Back to Goals Board").clicked() {
                self.step = GuidedStep::Goals;
            }
            return None;
        };

        // Populate sensible defaults lazily when empty (prefer framework ID -> EXE stem -> folder name).
        if self.export_out_dir.trim().is_empty() {
            let short_build = &catalog.build[..catalog.build.len().min(8)];
            self.export_out_dir = root.join("exports").join(short_build).display().to_string();
        }
        if self.export_library.trim().is_empty() {
            let exe_stem = Path::new(snapshot.exe.trim())
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty());
            let raw_lib = catalog
                .framework_id
                .as_deref()
                .or_else(|| snapshot.profile.as_ref().map(|p| p.framework_id.as_str()))
                .or(exe_stem)
                .or_else(|| root.file_name().and_then(|n| n.to_str()))
                .unwrap_or("sledgehammer.game");
            self.export_library = sanitize_library_name(raw_lib);
        }

        let counts = catalog.counts();
        metric_row(
            ui,
            &[
                ("Approved bindings", counts.exportable_approved),
                ("Held tombstones", counts.exportable_held),
                ("Total goals", counts.total),
            ],
        );
        ui.add_space(8.);

        eyebrow(ui, "APPROVED BINDINGS");
        let approved: Vec<&Goal> = catalog
            .goals
            .iter()
            .filter(|g| g.status == GoalStatus::Approved)
            .collect();
        if approved.is_empty() {
            muted(
                ui,
                "No goals are Approved yet. Verify and approve goals in Step 3 first.",
            );
        } else {
            for g in approved {
                let rva = g
                    .candidate
                    .as_ref()
                    .and_then(|c| c.rva)
                    .map_or_else(|| "?".into(), |r| format!("0x{r:X}"));
                ui.horizontal_wrapped(|ui| {
                    pill(ui, "Approved", ACCENT);
                    ui.label(format!("{}  ({})  ->  {rva}", g.id, g.kind.as_str()));
                });
            }
        }

        let held: Vec<&Goal> = catalog
            .goals
            .iter()
            .filter(|g| g.status == GoalStatus::Held)
            .collect();
        if !held.is_empty() {
            ui.add_space(6.);
            eyebrow(ui, "HELD TOMBSTONES");
            for g in held {
                ui.horizontal_wrapped(|ui| {
                    pill(ui, "Held", WARNING);
                    ui.colored_label(
                        WARNING,
                        format!(
                            "{}  —  {}",
                            g.id,
                            g.hold_reason.as_deref().unwrap_or("Held")
                        ),
                    );
                });
            }
        }

        if !synthetic {
            ui.add_space(10.);
            Frame::new()
                .fill(Color32::from_rgb(247, 250, 253))
                .stroke(egui::Stroke::new(1_f32, LINE))
                .corner_radius(8.)
                .inner_margin(14)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    eyebrow(ui, "PORTABLE EXPORT BUNDLE");
                    crate::ui::path_input(
                        ui,
                        "Output folder (writes dist/package/ and dev/)",
                        &mut self.export_out_dir,
                        true,
                        "Folder where the portable bundle will be written",
                        4096,
                    );
                    let lib_lbl = ui.label("Library namespace");
                    ui.add(
                        project_input(&mut self.export_library)
                            .desired_width(320.)
                            .hint_text("e.g. cyberpunk2077 or fablex.core"),
                    )
                    .labelled_by(lib_lbl.id);
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(
                            &mut self.export_sdk_rs,
                            "Generate dev/sdk.rs (Rust constants)",
                        );
                        ui.checkbox(&mut self.export_sdk_h, "Generate dev/sdk.h (C/C++ header)");
                    });
                    crate::ui::path_input(
                        ui,
                        "Optional Ed25519 signing seed file (emits dist/package/manifest.sig)",
                        &mut self.export_sign_key,
                        false,
                        "Leave blank for unsigned local bundle (32-byte raw or 64-hex seed)",
                        4096,
                    );
                    ui.add_space(4.);
                    let has_exportable = counts.exportable_approved + counts.exportable_held > 0;
                    let has_out = !self.export_out_dir.trim().is_empty();
                    let can_export = !busy && has_exportable && has_out;
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(can_export, |ui| primary(ui, "Export Portable Bundle"))
                            .inner
                            .clicked()
                        {
                            self.run_export_bundle(ui.ctx(), root);
                        }
                        if !can_export {
                            let why = if busy {
                                "Working in background..."
                            } else if !has_exportable {
                                "Approve (or hold) at least one verified goal in Step 3 to export."
                            } else {
                                "Choose an output folder above to enable export."
                            };
                            muted(ui, why);
                        }
                    });
                });

            if let Some(ref rep) = self.last_export {
                let open_root = PathBuf::from(&rep.out_dir);
                let open_dist = open_root.join("dist").join("package");
                let open_dev = open_root.join("dev");
                let mut folder_to_open: Option<PathBuf> = None;

                ui.add_space(8.);
                Frame::new()
                    .fill(TINT)
                    .stroke(egui::Stroke::new(1_f32, ACCENT))
                    .corner_radius(7.)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "Bundle verified and exported: {} (release {})",
                                rep.library, rep.release
                            ))
                            .font(semibold(ui, 15.))
                            .color(ACCENT),
                        );
                        muted(
                            ui,
                            &format!(
                                "Manifest SHA-256: {} · Payload SHA-256: {} · Signed: {}",
                                &rep.manifest_sha256[..16],
                                &rep.payload_sha256[..16],
                                if rep.signed { "yes (Ed25519)" } else { "no" },
                            ),
                        );
                        ui.add_space(6.);
                        ui.horizontal_wrapped(|ui| {
                            if primary(ui, "Open Export Folder").clicked() {
                                folder_to_open = Some(open_root.clone());
                            }
                            if ui.button("Open dist/package/").clicked() {
                                folder_to_open = Some(open_dist.clone());
                            }
                            if ui.button("Open dev/").clicked() {
                                folder_to_open = Some(open_dev.clone());
                            }
                        });
                        ui.add_space(4.);
                        eyebrow(ui, "DISTRIBUTABLE (SAFE TO SHIP)");
                        for f in &rep.dist_files {
                            let full = join_rel_native(&rep.out_dir, f);
                            ui.label(format!("  {}", full.display()));
                        }
                        ui.add_space(4.);
                        eyebrow(ui, "PRIVATE DEVELOPER FILES (KEEP PRIVATE)");
                        for f in &rep.dev_files {
                            let full = join_rel_native(&rep.out_dir, f);
                            ui.label(format!("  {}", full.display()));
                        }
                    });

                if let Some(dir) = folder_to_open {
                    if let Err(err) = open_folder_in_file_manager(&dir) {
                        self.feedback = Some(Err(err));
                    }
                }
            }

            ui.add_space(10.);
            self.show_framework_sync(
                ui,
                root,
                snapshot,
                counts.exportable_approved + counts.exportable_held > 0,
                busy,
            );
        }

        ui.add_space(10.);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if ui.button("<- Back to Goals Board").clicked() {
                self.step = GuidedStep::Goals;
            }
            if ui
                .button("Open Compatibility / Package Inspector")
                .clicked()
            {
                action = Some(GuidedAction::OpenAdvanced(View::Package));
            }
        });
        action
    }

    fn show_framework_sync(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &Snapshot,
        has_exportable: bool,
        busy: bool,
    ) {
        let Some(profile) = snapshot.profile.as_ref() else {
            show_optional_sync_note(ui);
            return;
        };
        let Some(sync_cfg) = profile.sync.as_ref() else {
            show_optional_sync_note(ui);
            return;
        };

        if self.sync_release.trim().is_empty() {
            self.sync_release = "1".into();
        }
        if self.sync_checkout_dir.trim().is_empty() && profile.root.join(".git").exists() {
            self.sync_checkout_dir = profile.root.display().to_string();
        }

        #[cfg(test)]
        let checker_ready = self.test_sync_checker.is_some() || profile.sync_companion_available();
        #[cfg(not(test))]
        let checker_ready = profile.sync_companion_available();

        let prev_checkout = self.sync_checkout_dir.clone();
        let prev_release = self.sync_release.clone();
        let prev_parent = self.sync_parent_dir.clone();
        let prev_exe = self.exe_input.clone();

        let mut want_preview = false;
        let mut want_apply = false;
        let mut want_discard = false;
        let mut folder_to_open: Option<PathBuf> = None;
        let mut copy_push_cmd: Option<String> = None;

        Frame::new()
            .fill(Color32::from_rgb(247, 250, 253))
            .stroke(egui::Stroke::new(1_f32, LINE))
            .corner_radius(8.)
            .inner_margin(14)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    eyebrow(ui, "LINKED FRAMEWORK SYNC");
                    if checker_ready {
                        pill(ui, "Trusted checker ready", ACCENT);
                    } else {
                        pill(ui, "Checker not installed", WARNING);
                    }
                });
                muted(
                    ui,
                    &format!(
                        "{} ({}) · Target table: {} · Branch format: {}/r<release>-<manifest8> (never main)",
                        profile.framework_name,
                        sync_cfg.library,
                        sync_cfg.table_path,
                        sync_cfg.branch_prefix,
                    ),
                );
                if !checker_ready {
                    ui.add_space(4.);
                    ui.colored_label(
                        WARNING,
                        format!(
                            "Install profiles/{}/ and checkers/{}{} beside Desktop to run read-only sync preview.",
                            profile.framework_id,
                            profile.framework_id,
                            std::env::consts::EXE_SUFFIX,
                        ),
                    );
                }

                ui.add_space(6.);
                crate::ui::path_input(
                    ui,
                    "Linked framework git checkout folder (must have a clean working tree)",
                    &mut self.sync_checkout_dir,
                    true,
                    "Path to your local framework repository root (e.g. C:\\dev\\fable-ext)",
                    4096,
                );
                crate::ui::path_input(
                    ui,
                    "Game executable (verified against build before staging)",
                    &mut self.exe_input,
                    false,
                    "Path to the exact game .exe matching this build",
                    4096,
                );
                ui.horizontal_wrapped(|ui| {
                    let rel_lbl = ui.label("Release #");
                    ui.add(
                        project_input(&mut self.sync_release)
                            .desired_width(64.)
                            .hint_text("1"),
                    )
                    .labelled_by(rel_lbl.id);
                    muted(
                        ui,
                        "Use 1 for first release, or increment for follow-up/same-build releases (r2+).",
                    );
                });
                let parsed_release = self.sync_release.trim().parse::<u32>().ok().filter(|&n| n >= 1);
                if parsed_release.is_some_and(|n| n > 1) {
                    crate::ui::path_input(
                        ui,
                        "Previous dist/package/ folder (required for release 2+)",
                        &mut self.sync_parent_dir,
                        true,
                        "Folder containing the previous release's manifest.json and table.shrt",
                        4096,
                    );
                }

                ui.add_space(6.);
                let has_checkout = !self.sync_checkout_dir.trim().is_empty();
                let has_exe = !self.exe_input.trim().is_empty();
                let parent_ok = parsed_release.is_some_and(|n| {
                    n == 1 || !self.sync_parent_dir.trim().is_empty()
                });
                let can_preview = !busy
                    && checker_ready
                    && has_exportable
                    && has_checkout
                    && has_exe
                    && parent_ok;

                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled_ui(can_preview, |ui| primary(ui, "Preview Framework Sync"))
                        .inner
                        .clicked()
                    {
                        want_preview = true;
                    }
                    if !can_preview {
                        let why = if busy {
                            "Working in background..."
                        } else if !checker_ready {
                            "Install the trusted framework checker beside Desktop first."
                        } else if !has_exportable {
                            "Approve or hold at least one verified goal in Step 3 first."
                        } else if !has_checkout {
                            "Select the linked framework git checkout folder above."
                        } else if !has_exe {
                            "Select the game .exe above to re-verify bindings."
                        } else {
                            "Enter a valid release number (and previous dist/package/ for release 2+)."
                        };
                        muted(ui, why);
                    }
                });
            });

        // Invalidate any stale preview immediately if any input field changed.
        if self.sync_checkout_dir != prev_checkout
            || self.sync_release != prev_release
            || self.sync_parent_dir != prev_parent
            || self.exe_input != prev_exe
        {
            self.last_sync_preview = None;
        }

        if let Some(ref preview) = self.last_sync_preview {
            ui.add_space(8.);
            Frame::new()
                .fill(Color32::from_rgb(242, 248, 255))
                .stroke(egui::Stroke::new(1_f32, ACCENT))
                .corner_radius(7.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "Verified Read-Only Sync Preview — {} (release {})",
                            preview.library, preview.release
                        ))
                        .font(semibold(ui, 15.))
                        .color(ACCENT),
                    );
                    ui.horizontal_wrapped(|ui| {
                        pill(ui, &format!("Added: {}", preview.diff.added.len()), ACCENT);
                        pill(ui, &format!("Moved: {}", preview.diff.moved.len()), TEAL);
                        pill(
                            ui,
                            &format!("Restored: {}", preview.diff.restored.len()),
                            ACCENT,
                        );
                        pill(
                            ui,
                            &format!("Held: {}", preview.diff.held.len()),
                            if preview.diff.held.is_empty() {
                                DIM
                            } else {
                                WARNING
                            },
                        );
                        pill(
                            ui,
                            &format!("Unchanged: {}", preview.diff.unchanged.len()),
                            DIM,
                        );
                    });
                    ui.add_space(4.);
                    let mut meta_parts = vec![
                        format!("Baseline SHA-256: {}", &preview.baseline_sha256[..16]),
                        format!("Candidate SHA-256: {}", &preview.candidate_sha256[..16]),
                        format!("Manifest: {}", &preview.manifest_sha256[..16]),
                    ];
                    if let Some(rev) = preview.table_revision {
                        meta_parts.push(format!("Table rev: {rev}"));
                    }
                    if let Some(mr) = preview.min_reader {
                        meta_parts.push(format!("Min reader: {mr}"));
                    }
                    muted(ui, &meta_parts.join(" · "));
                    ui.label(
                        RichText::new(format!(
                            "Target branch (never main): {}  ->  {}",
                            preview.branch_name, preview.table_path
                        ))
                        .font(semibold(ui, 13.)),
                    );

                    render_diff_bucket(ui, "ADDED", "+", &preview.diff.added, ACCENT);
                    render_diff_bucket(ui, "MOVED", "~", &preview.diff.moved, TEAL);
                    render_diff_bucket(ui, "RESTORED", "^", &preview.diff.restored, ACCENT);
                    render_diff_bucket(ui, "HELD", "!", &preview.diff.held, WARNING);
                    if preview.diff.changed_count() == 0 {
                        muted(ui, "No per-symbol changes listed (table metadata updated).");
                    }
                    for warn in &preview.warnings {
                        ui.colored_label(WARNING, format!("Warning: {warn}"));
                    }

                    ui.add_space(6.);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(!busy, |ui| primary(ui, "Approve & Commit to New Branch"))
                            .inner
                            .clicked()
                        {
                            want_apply = true;
                        }
                        if ui
                            .add_enabled_ui(!busy, |ui| ui.button("Discard Preview"))
                            .inner
                            .clicked()
                        {
                            want_discard = true;
                        }
                    });
                    muted(
                        ui,
                        &format!(
                            "Creates branch '{}', writes ONLY {}, and commits locally. Never commits to main and never pushes.",
                            preview.branch_name, preview.table_path
                        ),
                    );
                });
        }

        if let Some(ref applied) = self.last_sync_applied {
            let short_sha = &applied.commit_sha[..applied.commit_sha.len().min(10)];
            ui.add_space(8.);
            Frame::new()
                .fill(TINT)
                .stroke(egui::Stroke::new(1_f32, ACCENT))
                .corner_radius(7.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "Committed to new local branch: {}",
                            applied.branch
                        ))
                        .font(semibold(ui, 15.))
                        .color(ACCENT),
                    );
                    muted(
                        ui,
                        &format!(
                            "Commit: {short_sha} · Updated file: {} · Candidate SHA-256: {}",
                            applied.table_path,
                            &applied.candidate_sha256[..16],
                        ),
                    );
                    muted(
                        ui,
                        &format!(
                            "Main branch was untouched. Review your diff in the checkout, then run: git push -u origin {}",
                            applied.branch
                        ),
                    );
                    ui.add_space(6.);
                    ui.horizontal_wrapped(|ui| {
                        if primary(ui, "Open Framework Checkout").clicked() {
                            folder_to_open = Some(applied.checkout_root.clone());
                        }
                        if ui.button("Copy git push command").clicked() {
                            copy_push_cmd =
                                Some(format!("git push -u origin {}", applied.branch));
                        }
                    });
                });
        }

        if want_discard {
            self.last_sync_preview = None;
            self.feedback = Some(Ok("Discarded sync preview.".into()));
        } else if want_preview {
            self.run_sync_preview(ui.ctx(), root, snapshot);
        } else if want_apply {
            self.run_sync_apply(ui.ctx(), root);
        }
        if let Some(dir) = folder_to_open {
            if let Err(err) = open_folder_in_file_manager(&dir) {
                self.feedback = Some(Err(err));
            }
        }
        if let Some(cmd) = copy_push_cmd {
            ui.ctx().copy_text(cmd.clone());
            self.feedback = Some(Ok(format!("Copied '{cmd}' to clipboard.")));
        }
    }
}

fn show_optional_sync_note(ui: &mut Ui) {
    Frame::new()
        .fill(CANVAS)
        .stroke(egui::Stroke::new(1_f32, LINE))
        .corner_radius(8.)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            eyebrow(ui, "LINKED FRAMEWORK SYNC (OPTIONAL)");
            muted(
                ui,
                "Standalone projects use the Portable Export Bundle above. To preview and commit table updates directly to a new git branch in a framework repo (like Fable-EXT), open a framework profile declaring [profiles.sync] in sledgehammer.toml.",
            );
        });
}

fn render_diff_bucket(ui: &mut Ui, heading: &str, prefix: &str, keys: &[String], color: Color32) {
    if keys.is_empty() {
        return;
    }
    ui.add_space(4.);
    eyebrow(ui, heading);
    const MAX_SHOWN: usize = 12;
    for key in keys.iter().take(MAX_SHOWN) {
        ui.colored_label(color, format!("  {prefix} {key}"));
    }
    if keys.len() > MAX_SHOWN {
        muted(ui, &format!("  ... and {} more", keys.len() - MAX_SHOWN));
    }
}

fn open_folder_in_file_manager(path: &Path) -> Result<(), String> {
    if !path.is_dir() {
        return Err(format!("Folder does not exist: {}", path.display()));
    }
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer.exe");
        c.arg(path);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open folder {}: {e}", path.display()))
}

fn ok_outcome(msg: String) -> GuidedTaskOutcome {
    GuidedTaskOutcome {
        catalog: None,
        export: None,
        sync_preview: None,
        sync_applied: None,
        clear_sync_preview: false,
        clear_approve_draft: false,
        clear_batch_approve_draft: false,
        refresh_approvals: false,
        feedback: Ok(msg),
    }
}

fn err_outcome(msg: String) -> GuidedTaskOutcome {
    GuidedTaskOutcome {
        catalog: None,
        export: None,
        sync_preview: None,
        sync_applied: None,
        clear_sync_preview: false,
        clear_approve_draft: false,
        clear_batch_approve_draft: false,
        refresh_approvals: false,
        feedback: Err(msg),
    }
}

fn exe_display_name(exe_path: &Path) -> String {
    exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("game.exe")
        .to_owned()
}

fn join_rel_native(base: &str, rel_posix: &str) -> PathBuf {
    let mut out = PathBuf::from(base);
    for seg in rel_posix.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

fn pill(ui: &mut Ui, label: &str, color: Color32) {
    let fill = if color == WARNING {
        Color32::from_rgb(255, 240, 220)
    } else if color == ACCENT || color == TEAL {
        TINT
    } else {
        CANVAS
    };
    Frame::new()
        .inner_margin(Margin::symmetric(8, 3))
        .corner_radius(5.)
        .fill(fill)
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(12.).strong().color(color));
        });
}

fn metric_row(ui: &mut Ui, items: &[(&str, usize); 3]) {
    ui.columns(3, |cols| {
        for (col, (label, n)) in cols.iter_mut().zip(items) {
            Frame::new()
                .inner_margin(10)
                .corner_radius(7.)
                .fill(CANVAS)
                .show(col, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 3.;
                    ui.label(RichText::new(*label).font(semibold(ui, 13.)).color(DIM));
                    ui.label(RichText::new(count(*n)).font(semibold(ui, 22.)).color(INK));
                });
        }
    });
}

fn status_style(status: GoalStatus) -> (&'static str, Color32) {
    match status {
        GoalStatus::Pending => ("Pending", DIM),
        GoalStatus::Lead => ("Lead", Color32::from_rgb(27, 94, 168)),
        GoalStatus::ObservedLive => ("Observed Live", TEAL),
        GoalStatus::Approved => ("Approved", ACCENT),
        GoalStatus::Held => ("Held", WARNING),
    }
}

fn source_badge(source: &GoalSource) -> String {
    match source {
        GoalSource::FrameworkWish { directions_id, .. } => format!("Framework ({directions_id})"),
        GoalSource::FrameworkScreenValue { directions_id, .. } => {
            format!("Framework ({directions_id})")
        }
        GoalSource::FrameworkTableKey { .. } => "Framework table".into(),
        GoalSource::StarterPack { pack } => format!("Pack ({})", pack.as_str()),
        GoalSource::Custom => "Custom".into(),
    }
}

/// Extracts a canonical `0x...` hex RVA from evidence source citations such as
/// `fn:0x00014200` or `watchpoint:fn:0x00014200@0x14204`.
pub(crate) fn extract_fn_rva(source_ref: &str) -> Option<String> {
    let tail = source_ref
        .strip_prefix("fn:")
        .or_else(|| source_ref.strip_prefix("watchpoint:fn:"))?;
    let hex_part = tail.split('@').next()?;
    let digits = hex_part
        .strip_prefix("0x")
        .or_else(|| hex_part.strip_prefix("0X"))?;
    let rva = u32::from_str_radix(digits, 16).ok()?;
    Some(format!("0x{rva:X}"))
}

#[cfg(test)]
mod tests {
    use super::{extract_fn_rva, GuidedState};

    #[test]
    fn extract_fn_rva_parses_canonical_and_watchpoint_refs() {
        assert_eq!(extract_fn_rva("fn:0x00014200").as_deref(), Some("0x14200"));
        assert_eq!(
            extract_fn_rva("watchpoint:fn:0x00001040@0x1044").as_deref(),
            Some("0x1040")
        );
        assert_eq!(extract_fn_rva("string:hello"), None);
        assert_eq!(extract_fn_rva("fn:not_hex"), None);
    }

    #[test]
    fn select_goal_clears_per_goal_reasons_but_keeps_exe_input() {
        let mut state = GuidedState {
            selected_goal: Some("core.local_player".into()),
            exe_input: "/path/to/game.exe".into(),
            approve_reason: "Verified local player pointer".into(),
            hold_reason: "Waiting on live check".into(),
            acknowledge_hold: true,
            feedback: Some(Ok("saved".into())),
            ..Default::default()
        };
        state.select_goal("rpg.health_damage".into());
        assert_eq!(state.selected_goal.as_deref(), Some("rpg.health_damage"));
        assert_eq!(state.exe_input, "/path/to/game.exe");
        assert!(state.approve_reason.is_empty());
        assert!(state.hold_reason.is_empty());
        assert!(!state.acknowledge_hold);
        assert!(state.feedback.is_none());
    }
}
