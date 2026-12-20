//! The Autopilot view: what a run is doing, its goals, spend, live session and picture,
//! the consent card, and the model's approvals.
//!
//! One background thread reads the run folder (see [`crate::autopilot`]); the view only
//! draws what it last sent. File metadata is checked before anything large is parsed, and
//! the thread asks again every second while the view is open and every 5 s otherwise (the
//! Overview line needs to know about an open consent request).
use super::*;
use crate::autopilot::{
    self as run, Cap, Consent, Flag, Part, PictureState, RunSnapshot, Stage, GOAL_STATES,
};
use sledgehammer_discover::goals::GoalCatalog;
use std::time::{Duration, Instant};

const OPEN_RATE: Duration = Duration::from_millis(1000);
const IDLE_RATE: Duration = Duration::from_millis(5000);
const AMBER: Color32 = Color32::from_rgb(255, 244, 229);

/// What the view asks of the window.
pub(super) enum Action {
    /// Open the approvals inbox (Step 3 of the guided flow).
    OpenApprovals,
}

struct Job {
    generation: u64,
    root: PathBuf,
    want: Option<String>,
    full: bool,
}

struct Out {
    generation: u64,
    full: bool,
    reading: run::Reading,
}

/// The view's state and its reader thread.
pub(super) struct Panel {
    jobs: mpsc::SyncSender<Job>,
    replies: Receiver<Out>,
    root: Option<PathBuf>,
    generation: u64,
    running: bool,
    next: Instant,
    last_full: bool,
    /// The project has runs: the rail shows the view.
    pub(super) visible: bool,
    /// The run the owner picked; the newest when `None`.
    pub(super) selected: Option<String>,
    consent: Consent,
    snap: Option<RunSnapshot>,
    pub(super) texture: Option<(String, egui::TextureHandle)>,
    picture_error: Option<String>,
    confirm_stop: Option<String>,
    notice: Option<String>,
}

fn consent_verb(kind: &str) -> &'static str {
    if kind == "attach" {
        "attach to"
    } else {
        "launch"
    }
}

fn money(usd: f64) -> String {
    format!("${usd:.2}")
}

fn stage_words(stage: &str) -> String {
    match stage {
        "run" => "starting".into(),
        "S0" => "S0, preflight".into(),
        "S1" => "S1, recon".into(),
        "S2" => "S2, indexing".into(),
        "S3" => "S3, loading goals".into(),
        "S4" => "S4, working the open goals".into(),
        "" => "not reported".into(),
        other => other.into(),
    }
}

fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then) / 1000;
    match s {
        0..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        _ => format!("{} h {} min ago", s / 3600, (s / 60) % 60),
    }
}

fn left(ms: u64) -> String {
    let s = ms.div_ceil(1000);
    format!("{} min {:02} s", s / 60, s % 60)
}

fn at(ms: u64) -> String {
    run::utc_text(ms)
}

impl Panel {
    pub(super) fn new(ctx: &Context) -> Self {
        let (jobs, inbox) = mpsc::sync_channel::<Job>(1);
        let (outbox, replies) = mpsc::sync_channel::<Out>(1);
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let mut reader = run::Reader::default();
            while let Ok(job) = inbox.recv() {
                let reading = reader.read(&job.root, job.want.as_deref(), job.full);
                let out = Out {
                    generation: job.generation,
                    full: job.full,
                    reading,
                };
                if outbox.send(out).is_err() {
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
            next: Instant::now(),
            last_full: false,
            visible: false,
            selected: None,
            consent: Consent::None,
            snap: None,
            texture: None,
            picture_error: None,
            confirm_stop: None,
            notice: None,
        }
    }

    fn reset(&mut self) {
        self.generation += 1;
        self.running = false;
        self.next = Instant::now();
        self.visible = false;
        self.selected = None;
        self.consent = Consent::None;
        self.snap = None;
        self.texture = None;
        self.picture_error = None;
        self.confirm_stop = None;
        self.notice = None;
    }

    fn refresh_soon(&mut self) {
        self.next = Instant::now();
    }

    /// Takes the reader's answer and asks again when it is time. `open` is whether the
    /// Autopilot view is on screen.
    pub(super) fn poll(&mut self, ctx: &Context, root: Option<&Path>, open: bool) {
        if self.root.as_deref() != root {
            self.reset();
            self.root = root.map(Path::to_path_buf);
        }
        if let Ok(out) = self.replies.try_recv() {
            self.running = false;
            if out.generation == self.generation {
                self.take(ctx, out);
            }
        }
        let Some(root) = self.root.clone() else {
            return;
        };
        if open && !self.last_full {
            self.refresh_soon();
        }
        if !self.running && Instant::now() >= self.next {
            let job = Job {
                generation: self.generation,
                root,
                want: self.selected.clone(),
                full: open,
            };
            self.running = self.jobs.try_send(job).is_ok();
            self.last_full = open && self.running;
            self.next = Instant::now() + if open { OPEN_RATE } else { IDLE_RATE };
        }
        ctx.request_repaint_after(self.next.saturating_duration_since(Instant::now()));
    }

    fn clear_run(&mut self) {
        self.generation += 1;
        self.snap = None;
        self.consent = Consent::None;
        self.texture = None;
        self.picture_error = None;
        self.confirm_stop = None;
        self.notice = None;
        self.refresh_soon();
    }

    fn current(&self, id: &str) -> bool {
        let Some(root) = self.root.as_deref() else {
            return false;
        };
        if let Some(selected) = self.selected.as_deref() {
            return selected == id;
        }
        run::latest(root)
            .or_else(|| run::list_runs(root).into_iter().next())
            .as_deref()
            == Some(id)
    }

    fn take(&mut self, ctx: &Context, out: Out) {
        if out.generation != self.generation {
            return;
        }
        let reading = out.reading;
        let incoming = reading.snapshot.run_id.as_deref();
        if incoming.is_some_and(|id| !self.current(id)) {
            if self
                .selected
                .as_ref()
                .is_some_and(|id| !reading.snapshot.runs.contains(id))
            {
                self.selected = None;
            }
            self.clear_run();
            return;
        }
        if self.snap.as_ref().and_then(|s| s.run_id.as_deref()) != incoming {
            self.snap = None;
            self.confirm_stop = None;
            self.texture = None;
            self.picture_error = None;
            self.notice = None;
        }
        self.visible = reading.snapshot.has_runs;
        self.consent = reading.snapshot.consent.clone();
        if !out.full {
            return;
        }
        if let Some((key, picture)) = reading.picture {
            match picture {
                Ok(p) => {
                    let image =
                        egui::ColorImage::from_rgba_unmultiplied([p.width, p.height], &p.rgba);
                    let texture =
                        ctx.load_texture("autopilot-picture", image, egui::TextureOptions::LINEAR);
                    self.texture = Some((key, texture));
                    self.picture_error = None;
                }
                Err(e) => {
                    self.texture = None;
                    self.picture_error = Some(e);
                }
            }
        }
        if !matches!(reading.snapshot.picture, PictureState::Shown(_)) {
            self.texture = None;
            self.picture_error = None;
        }
        self.snap = Some(reading.snapshot);
    }

    /// Reads the run folder now, on this thread. Tests use it for a settled frame.
    #[cfg(test)]
    pub(super) fn refresh_now(&mut self, ctx: &Context, root: &Path, open: bool) {
        let want = self.selected.clone();
        self.reset();
        self.selected.clone_from(&want);
        self.root = Some(root.to_path_buf());
        let mut reader = run::Reader::default();
        let reading = reader.read(root, want.as_deref(), open);
        self.take(
            ctx,
            Out {
                generation: self.generation,
                full: open,
                reading,
            },
        );
        self.last_full = open;
        self.next = Instant::now() + Duration::from_secs(3600);
    }

    /// The line the Overview shows while a consent request is open.
    pub(super) fn ask_line(&self) -> Option<String> {
        match (&self.consent, self.consent.stage(run::now_ms())) {
            (Consent::Request(req, _), Stage::Open(_)) => Some(format!(
                "Autopilot asks to {} {}",
                consent_verb(&req.kind),
                req.game
            )),
            _ => None,
        }
    }

    fn run_dir(&self) -> Option<PathBuf> {
        let id = self.snap.as_ref()?.run_id.as_ref()?;
        let root = self.root.as_ref()?;
        self.current(id).then(|| run::runs_root(root).join(id))
    }

    fn flag(&mut self, flag: Flag, set: bool) {
        let Some(dir) = self.run_dir() else {
            self.clear_run();
            return;
        };
        self.generation += 1;
        if flag == Flag::Stop
            && self.confirm_stop.as_deref() != dir.file_name().and_then(|n| n.to_str())
        {
            self.confirm_stop = None;
            return;
        }
        let done = if set {
            run::set_flag(&dir, flag)
        } else {
            run::clear_flag(&dir, flag)
        };
        self.notice = done.err();
        self.confirm_stop = None;
        self.refresh_soon();
    }

    pub(super) fn answer(&mut self, request_id: &str, yes: bool) {
        let Some(dir) = self.run_dir() else {
            self.clear_run();
            return;
        };
        self.generation += 1;
        let Consent::Request(req, None) = &self.consent else {
            return;
        };
        if req.id != request_id {
            return;
        }
        match run::answer_seen(&dir, req, yes) {
            Ok(answer) => {
                self.notice = None;
                if let Consent::Request(_, slot) = &mut self.consent {
                    *slot = Some(answer);
                }
            }
            Err(e) => self.notice = Some(e),
        }
        self.refresh_soon();
    }

    /// Draws the view.
    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        catalog: Option<&GoalCatalog>,
        inbox: &approvals::ApprovalInbox,
    ) -> Option<Action> {
        let mut action = None;
        let now = run::now_ms();
        if let Some(note) = self.notice.clone() {
            ui.colored_label(WARNING, note);
        }

        let Some(snap) = self.snap.clone() else {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Reading the run folder");
            });
            return None;
        };
        let Some(run_id) = snap.run_id.clone() else {
            muted(
                ui,
                "No Autopilot run yet. Start one with sledgehammer-autopilot run.",
            );
            return None;
        };
        self.consent_card(ui, now);
        self.run_card(ui, &snap, &run_id, now);
        now_card(ui, &snap);
        goals_card(ui, catalog, &snap);
        self.session_card(ui, &snap, now);
        if let Some(a) = approvals_card(ui, &snap, inbox, &run_id) {
            action = Some(a);
        }
        action
    }

    fn consent_card(&mut self, ui: &mut Ui, now: u64) {
        let stage = self.consent.stage(now);
        let request = match (&self.consent, &stage) {
            (Consent::Request(req, _), _) => Some((**req).clone()),
            _ => None,
        };
        match (&stage, request) {
            (Stage::NoRequest, _) => {}
            (Stage::Error(e), _) => {
                ui.colored_label(WARNING, format!("Consent files cannot be read: {e}"));
                muted(ui, "No answer is offered until they can.");
            }
            (stage, Some(req)) => {
                let mut clicked = None;
                Frame::new()
                    .fill(AMBER)
                    .stroke(egui::Stroke::new(1.5_f32, WARNING))
                    .corner_radius(8.)
                    .inner_margin(14)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let verb = consent_verb(&req.kind);
                        ui.label(
                            RichText::new(format!("Autopilot asks to {verb} {}", req.game))
                                .font(semibold(ui, 18.))
                                .color(WARNING),
                        );
                        match stage {
                            Stage::Open(ms) => {
                                ui.label(format!("Time left: {}", left(*ms)));
                            }
                            Stage::Expired => {
                                ui.colored_label(
                                    WARNING,
                                    format!(
                                        "This request expired {}. It was not answered.",
                                        ago(now, req.expires_ms)
                                    ),
                                );
                            }
                            Stage::Answered(a) => {
                                ui.label(format!(
                                    "Answered {} by {} at {}.",
                                    a.answer,
                                    if a.by.is_empty() { "unknown" } else { &a.by },
                                    at(a.at_ms)
                                ));
                            }
                            _ => {}
                        }
                        ui.label(format!("Game: {}", req.game));
                        ui.label(format!("Kind: {}", req.kind));
                        if !req.launch_conditions.is_empty() {
                            let label = if req.kind == "attach" {
                                "Attach"
                            } else {
                                "Launch"
                            };
                            ui.label(format!("{label} conditions: {}", req.launch_conditions));
                        }
                        if !req.basis.is_empty() {
                            ui.label(format!("Basis: {}", req.basis));
                        }
                        eyebrow(ui, "The model's reason");
                        ui.label(&req.reason);
                        if matches!(stage, Stage::Open(_)) {
                            ui.horizontal_wrapped(|ui| {
                                if primary(ui, &format!("Yes, {verb} {}", req.game)).clicked() {
                                    clicked = Some(true);
                                }
                                if ui.button("No").clicked() {
                                    clicked = Some(false);
                                }
                            });
                        }
                    });
                ui.add_space(8.);
                if let Some(yes) = clicked {
                    self.answer(&req.id, yes);
                }
            }
            _ => {}
        }
    }

    fn run_card(&mut self, ui: &mut Ui, snap: &RunSnapshot, run_id: &str, now: u64) {
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Run").font(semibold(ui, 17.)));
                let shown = if snap.runs.first().map(String::as_str) == Some(run_id) {
                    format!("{run_id} (newest)")
                } else {
                    run_id.to_owned()
                };
                let picker = egui::ComboBox::from_id_salt("autopilot-run")
                    .selected_text(shown.clone())
                    .show_ui(ui, |ui| {
                        for (i, id) in snap.runs.iter().enumerate() {
                            let text = if i == 0 {
                                format!("{id} (newest)")
                            } else {
                                id.clone()
                            };
                            if ui.selectable_label(id == run_id, text).clicked() && id != run_id {
                                self.selected = (i != 0).then(|| id.clone());
                                self.clear_run();
                            }
                        }
                    });
                picker.response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::ComboBox, true, shown.clone())
                });
            });
            match &snap.state {
                Part::Ok(state) => {
                    let word = match state.status.as_str() {
                        "running" if snap.stopped => "Stop requested",
                        "running" if snap.paused => "Pause requested",
                        "running" => "Running",
                        "paused" => "Paused",
                        "stopped" => "Stopped",
                        "finished" => "Finished",
                        other => other,
                    };
                    ui.label(
                        RichText::new(format!("{word}, stage {}", stage_words(&state.stage)))
                            .font(semibold(ui, 16.)),
                    );
                    if let Some(reason) = &state.reason {
                        ui.label(format!("Why: {reason}"));
                    }
                    if let Some(t) = state.created_ms {
                        ui.label(format!("Started {} ({})", at(t), ago(now, t)));
                    }
                    if let Some(t) = state.finished_ms {
                        ui.label(format!("Ended {} ({})", at(t), ago(now, t)));
                    }
                }
                Part::Missing => muted(ui, "state.json is not there yet."),
                Part::Bad(e) => {
                    ui.colored_label(WARNING, format!("The run state cannot be read: {e}"));
                }
            }
            spend_line(ui, snap);
            self.buttons(ui, snap);
        });
        ui.add_space(8.);
    }

    fn buttons(&mut self, ui: &mut Ui, snap: &RunSnapshot) {
        let over = matches!(&snap.state, Part::Ok(s) if matches!(s.status.as_str(), "stopped" | "finished"));
        if over {
            muted(ui, "This run is over.");
            return;
        }
        if snap.stopped {
            muted(ui, "Stop is set. The run halts at its next check.");
            return;
        }
        if self.confirm_stop.is_some() && self.confirm_stop == snap.run_id {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Stop this run for good?")
                        .strong()
                        .color(WARNING),
                );
                if ui.button("Stop").clicked() {
                    self.flag(Flag::Stop, true);
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_stop = None;
                }
            });
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if snap.paused {
                if ui.button("Resume").clicked() {
                    self.flag(Flag::Pause, false);
                }
            } else if matches!(&snap.state, Part::Ok(s) if s.status == "paused") {
                muted(
                    ui,
                    "Paused by a rule. Run sledgehammer-autopilot run to resume it.",
                );
            } else if ui.button("Pause").clicked() {
                self.flag(Flag::Pause, true);
            }
            if ui
                .button("Stop")
                .on_hover_text("Stop is final: a stopped run is never resumed.")
                .clicked()
            {
                self.confirm_stop.clone_from(&snap.run_id);
            }
        });
    }

    fn session_card(&mut self, ui: &mut Ui, snap: &RunSnapshot, now: u64) {
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Live session").font(semibold(ui, 17.)));
            match &snap.session {
                Part::Missing => muted(ui, "No live session in this run."),
                Part::Bad(e) => {
                    ui.colored_label(WARNING, format!("The session file cannot be read: {e}"));
                }
                Part::Ok(s) => {
                    ui.label(format!("Session {}, {}", s.n, s.kind));
                    if s.kind != "attach" && !s.launcher.is_empty() {
                        ui.label(format!("Launcher: {}", s.launcher));
                    }
                    let by = if s.consent_by.is_empty() {
                        String::new()
                    } else {
                        format!(", answered by {}", s.consent_by)
                    };
                    if !s.consent_basis.is_empty() || !by.is_empty() {
                        ui.label(format!("Consent: {}{by}", s.consent_basis));
                    }
                    if let Some(t) = s.started_ms {
                        ui.label(format!("Started {} ({})", at(t), ago(now, t)));
                    }
                    let link = match (s.link_up_ms, s.ended_ms) {
                        (Some(t), None) => format!("Link is up (since {})", at(t)),
                        (Some(t), Some(_)) => format!("Link came up at {}", at(t)),
                        (None, None) => "Link is not up yet".to_owned(),
                        (None, Some(_)) => "Link never came up".to_owned(),
                    };
                    ui.label(link);
                    if let Some(t) = s.ended_ms {
                        let why = s.end_reason.as_deref().unwrap_or("no reason given");
                        ui.label(format!("Ended {}: {why}", at(t)));
                    }
                    if s.crashed {
                        ui.label(
                            RichText::new("The game crashed in this session.")
                                .strong()
                                .color(WARNING),
                        );
                    }
                }
            }
            match &snap.recipe {
                Part::Ok(r) => {
                    let steps = r.steps.map_or(String::new(), |n| format!(", {n} steps"));
                    ui.label(format!("Latest recipe: {}, {}{steps}", r.goal, r.status));
                }
                Part::Bad(e) => {
                    ui.colored_label(WARNING, format!("A recipe result cannot be read: {e}"));
                }
                Part::Missing => {}
            }
            match &snap.picture {
                PictureState::Refused(why) => {
                    ui.colored_label(WARNING, why);
                }
                PictureState::None => {}
                PictureState::Shown(_) => {
                    if let Some(e) = &self.picture_error {
                        ui.colored_label(WARNING, e);
                    } else if let Some((_, texture)) = &self.texture {
                        let size = texture.size_vec2();
                        let width = ui.available_width().min(size.x);
                        ui.add(
                            egui::Image::new(egui::load::SizedTexture::new(texture.id(), size))
                                .max_size(egui::vec2(width, 300.))
                                .maintain_aspect_ratio(true)
                                .alt_text("The newest screenshot of the live session"),
                        );
                        muted(ui, "This picture never leaves the PC through Desktop.");
                    }
                }
            }
        });
        ui.add_space(8.);
    }
}

fn spend_line(ui: &mut Ui, snap: &RunSnapshot) {
    let spent = match &snap.journal {
        Part::Ok(j) => j.spend_usd,
        _ => 0.,
    };
    let text = match &snap.cap {
        Part::Ok(Cap::Usd(cap)) => format!("Spend: {} of {}", money(spent), money(*cap)),
        Part::Bad(_) => format!("Spend: {}, cap unreadable", money(spent)),
        _ => format!("Spend: {}, no cap", money(spent)),
    };
    let over = matches!(&snap.cap, Part::Ok(Cap::Usd(cap)) if spent >= *cap);
    ui.label(if over {
        RichText::new(text).strong().color(WARNING)
    } else {
        RichText::new(text)
    });
    if let Part::Bad(e) = &snap.cap {
        ui.colored_label(WARNING, e);
    }
}

fn now_card(ui: &mut Ui, snap: &RunSnapshot) {
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("Now").font(semibold(ui, 17.)));
        match &snap.journal {
            Part::Missing => muted(ui, "The journal is empty so far."),
            Part::Bad(e) => {
                ui.colored_label(WARNING, format!("The journal cannot be read: {e}"));
            }
            Part::Ok(j) if j.rows.is_empty() => muted(ui, "The journal is empty so far."),
            Part::Ok(j) => {
                for row in j.rows.iter().rev() {
                    let mut line = format!("{}  {} / {}", row.seq, row.stage, row.step);
                    for part in [&row.tool, &row.goal].into_iter().flatten() {
                        line.push_str("  ");
                        line.push_str(part);
                    }
                    line.push_str(&format!("  [{}]", row.status));
                    if let Some(note) = &row.note {
                        line.push_str("  ");
                        line.push_str(note);
                    }
                    let warn = matches!(row.status.as_str(), "failed" | "refused");
                    ui.label(if warn {
                        RichText::new(line).color(WARNING)
                    } else {
                        RichText::new(line)
                    });
                }
                if j.bad_lines > 0 {
                    muted(
                        ui,
                        &format!("{} journal lines were not readable.", j.bad_lines),
                    );
                }
            }
        }
    });
    ui.add_space(8.);
}

fn goals_card(ui: &mut Ui, catalog: Option<&GoalCatalog>, snap: &RunSnapshot) {
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("Goals by state").font(semibold(ui, 17.)));
        let Some(catalog) = catalog else {
            muted(ui, "This project has no goal catalog yet.");
            return;
        };
        let start = snap.goals_start.ok();
        if let Part::Bad(e) = &snap.goals_start {
            ui.colored_label(WARNING, format!("The start counts cannot be read: {e}"));
        }
        for (key, label) in GOAL_STATES {
            let now = catalog
                .goals
                .iter()
                .filter(|g| g.status.as_str() == key)
                .count();
            let mut line = format!("{label}: {now}");
            if let Some(start) = start {
                let before = start.get(key).copied().unwrap_or(0);
                if now != before {
                    let delta =
                        i64::try_from(now).unwrap_or(0) - i64::try_from(before).unwrap_or(0);
                    line.push_str(&format!("   ({delta:+} since the run started)"));
                }
            }
            ui.label(line);
        }
    });
    ui.add_space(8.);
}

fn approvals_card(
    ui: &mut Ui,
    snap: &RunSnapshot,
    inbox: &approvals::ApprovalInbox,
    run_id: &str,
) -> Option<Action> {
    let mut action = None;
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("The model's approvals").font(semibold(ui, 17.)));
        let queued = inbox.model_approvals_of(run_id);
        if queued.is_empty() {
            muted(
                ui,
                "No model approvals from this run in the approval queue.",
            );
        }
        for (goal, marker, hint, decided) in &queued {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Goal {goal}"));
                ui.label(RichText::new(marker).strong().color(TEAL))
                    .on_hover_text(hint);
                if *decided {
                    muted(ui, "decided");
                }
            });
        }
        if ui.button("Open the approvals inbox").clicked() {
            action = Some(Action::OpenApprovals);
        }
        match &snap.report {
            Part::Missing => muted(ui, "The run report is written when the run ends."),
            Part::Bad(e) => {
                ui.colored_label(WARNING, format!("The report cannot be read: {e}"));
            }
            Part::Ok(report) => {
                ui.separator();
                ui.label(RichText::new("From the run report").font(semibold(ui, 15.)));
                if !report.counts.is_empty() {
                    let counts: Vec<String> = report
                        .counts
                        .iter()
                        .map(|(l, n)| format!("{n} {l}"))
                        .collect();
                    ui.label(counts.join(", "));
                }
                if report.approvals.is_empty() {
                    muted(ui, "The model approved nothing in this run.");
                }
                for a in &report.approvals {
                    let attested = a.roads.iter().filter(|r| r.tool_checked).count();
                    let asserted = a.roads.len() - attested;
                    ui.label(RichText::new(format!("Goal {}, {} tier", a.goal, a.tier)).strong());
                    let flags = if a.flags.is_empty() {
                        "none".to_owned()
                    } else {
                        a.flags.join(", ")
                    };
                    ui.label(format!("Flags: {flags}"));
                    ui.label(format!(
                        "Roads: {attested} checked by a tool, {asserted} only asserted"
                    ));
                    if a.waits_for_owner {
                        ui.label(RichText::new("Waits for you").color(WARNING));
                    }
                    eyebrow(ui, "The model's words");
                    for b in &a.beliefs {
                        ui.label(format!("Belief: {b}"));
                    }
                    for r in &a.rivals {
                        ui.label(format!("Rival ruled out: {r}"));
                    }
                    ui.label(format!("Reason: {}", a.reason));
                }
            }
        }
    });
    action
}

impl Desktop {
    /// Whether the Autopilot view is the one on screen.
    pub(super) fn autopilot_open(&self) -> bool {
        self.local
            && !self.home
            && self.advanced_inspector
            && self.request.view == View::Autopilot
            && !self.runner.visible
            && !self.patch_active()
    }

    pub(super) fn autopilot_view(&mut self, ui: &mut Ui) {
        let catalog = self.snapshot.as_ref().and_then(|s| s.goals.as_ref());
        if let Some(Action::OpenApprovals) = self.autopilot.show(ui, catalog, &self.approvals) {
            self.guided.step = goals::GuidedStep::Goals;
            self.advanced_inspector = false;
            self.local = true;
        }
    }

    /// The line on the Overview (and the guided workspace) while a request waits. `true`
    /// when the owner asked to see it.
    pub(super) fn autopilot_ask(&mut self, ui: &mut Ui) -> bool {
        let Some(line) = self.autopilot.ask_line() else {
            return false;
        };
        let mut open = false;
        Frame::new()
            .fill(AMBER)
            .stroke(egui::Stroke::new(1_f32, WARNING))
            .corner_radius(6.)
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(line).strong().color(WARNING));
                    open = ui.button("Review").clicked();
                });
            });
        ui.add_space(6.);
        open
    }
}

#[cfg(test)]
mod poll_tests {
    use super::*;

    #[test]
    fn selection_and_latest_changes_invalidate_delayed_readings_and_stop() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let runs = run::runs_root(root);
        for id in ["first", "second"] {
            std::fs::create_dir_all(runs.join(id)).unwrap();
        }
        let latest = runs.join("latest");
        std::fs::write(&latest, "first").unwrap();
        let ctx = Context::default();
        let mut panel = Panel::new(&ctx);
        panel.refresh_now(&ctx, root, true);
        let mut reader = run::Reader::default();
        let delayed = Out {
            generation: panel.generation,
            full: true,
            reading: reader.read(root, None, true),
        };
        panel.confirm_stop = Some("first".into());
        std::fs::write(&latest, "second").unwrap();
        panel.take(&ctx, delayed);
        assert!(panel.snap.is_none());
        assert!(panel.confirm_stop.is_none());
        panel.refresh_now(&ctx, root, true);
        assert_eq!(panel.run_dir(), Some(runs.join("second")));
        panel.confirm_stop = Some("second".into());
        std::fs::write(&latest, "first").unwrap();
        panel.take(
            &ctx,
            Out {
                generation: panel.generation,
                full: false,
                reading: reader.read(root, None, false),
            },
        );
        assert!(panel.run_dir().is_none());
        assert!(panel.confirm_stop.is_none());
        let stale = Out {
            generation: panel.generation,
            full: true,
            reading: reader.read(root, None, true),
        };
        panel.selected = Some("second".into());
        panel.clear_run();
        panel.take(&ctx, stale);
        assert!(panel.snap.is_none());
        assert!(matches!(panel.consent, Consent::None));
    }
}
