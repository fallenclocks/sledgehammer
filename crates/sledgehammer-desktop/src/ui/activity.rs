//! A single outstanding read, independent of query navigation and local checks.
use super::*;
use sledgehammer_discover::activity::{self, Client, Outcome, Scope, Session, Tool};
use std::time::{Duration, Instant};

const RATE: Duration = Duration::from_millis(950);
enum Feed {
    Unavailable,
    Reading,
    Changed,
    Failed,
    Sessions(Vec<Session>),
}
struct Reply {
    generation: u64,
    started: Instant,
    feed: Feed,
}
pub(super) struct Monitor {
    pub(super) preview: bool,
    focus_close: bool,
    jobs: mpsc::SyncSender<(u64, Scope)>,
    replies: Receiver<Reply>,
    scope: Option<Scope>,
    generation: u64,
    running: bool,
    next: Instant,
    last: Option<Instant>,
    feed: Feed,
}

fn read(scope: &Scope) -> Feed {
    if !scope.is_current() {
        return Feed::Changed;
    }
    let Ok(sessions) = activity::read(scope) else {
        return Feed::Failed;
    };
    if !scope.is_current() {
        return Feed::Changed;
    }
    Feed::Sessions(sessions)
}

impl Monitor {
    pub(super) fn new(ctx: &Context) -> Self {
        let (jobs, inbox) = mpsc::sync_channel::<(u64, Scope)>(1);
        let (outbox, replies) = mpsc::sync_channel(1);
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            while let Ok((generation, scope)) = inbox.recv() {
                let started = Instant::now();
                if outbox
                    .send(Reply {
                        generation,
                        started,
                        feed: read(&scope),
                    })
                    .is_err()
                {
                    break;
                }
                repaint.request_repaint();
            }
        });
        Self {
            preview: false,
            focus_close: false,
            jobs,
            replies,
            scope: None,
            generation: 0,
            running: false,
            next: Instant::now(),
            last: None,
            feed: Feed::Unavailable,
        }
    }
    pub(super) fn reset(&mut self) {
        self.preview = false;
        self.scope = None;
        self.generation += 1;
        self.last = None;
        self.next = Instant::now();
        self.feed = Feed::Unavailable;
    }
    pub(super) fn poll(&mut self, ctx: &Context, scope: Option<&Scope>) {
        if self.scope.as_ref() != scope {
            self.reset();
            self.scope = scope.cloned();
            if scope.is_some() {
                self.feed = Feed::Reading;
            }
        }
        if let Ok(reply) = self.replies.try_recv() {
            self.running = false;
            if self.generation == reply.generation {
                self.last = Some(reply.started);
                self.feed = reply.feed;
            }
        }
        let Some(scope) = scope else { return };
        if matches!(self.feed, Feed::Changed) {
            // Only a fresh project snapshot can establish a new binding.
            return;
        }
        if self.last.is_some_and(|t| t.elapsed() > RATE * 3) {
            self.feed = Feed::Reading;
        }
        if !self.running && Instant::now() >= self.next {
            self.running = self.jobs.try_send((self.generation, scope.clone())).is_ok();
            if !self.running {
                self.feed = Feed::Failed;
            }
            self.next = Instant::now() + RATE;
        }
        ctx.request_repaint_after(if self.running {
            RATE
        } else {
            self.next.saturating_duration_since(Instant::now())
        });
    }
    #[cfg(test)]
    pub(super) fn simulate(&mut self, items: Vec<Session>) {
        self.feed = Feed::Sessions(items);
        self.last = Some(Instant::now());
    }
    #[cfg(test)]
    pub(super) fn simulate_change(&mut self) {
        self.feed = Feed::Changed;
    }
    pub(super) fn status(&self) -> &'static str {
        match &self.feed {
            Feed::Unavailable => "Activity unavailable",
            Feed::Reading => "Refreshing activity",
            Feed::Changed => "Reload project",
            Feed::Failed => "Activity unreadable",
            Feed::Sessions(items) if items.is_empty() => "Waiting for activity",
            Feed::Sessions(items) if items.iter().any(|s| !s.closed && s.active.is_some()) => {
                "Tool running"
            }
            Feed::Sessions(items) if items.iter().filter(|s| !s.closed).nth(1).is_some() => {
                "Idle sessions"
            }
            Feed::Sessions(items) if items.iter().any(|s| !s.closed) => "Idle session",
            Feed::Sessions(_) => "Session ended",
        }
    }
    pub(super) fn open_preview(&mut self) {
        self.preview = true;
        self.focus_close = true;
    }
    pub(super) fn indicator(&mut self, ui: &mut Ui) {
        if ui
            .add(
                egui::Button::new(
                    RichText::new(format!("MCP   ·   {}", self.status()))
                        .size(13.)
                        .color(MINT),
                )
                .frame(false)
                .min_size(egui::vec2(0., 22.)),
            )
            .on_hover_text("View MCP activity without leaving this page")
            .clicked()
        {
            self.open_preview();
        }
    }
    fn show(&self, ui: &mut Ui) {
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Tool activity").font(semibold(ui, 17.)));
            muted(ui, self.status());
        });
        match &self.feed {
            Feed::Unavailable => muted(ui, "Open a valid saved project to view activity."),
            Feed::Reading => {
                ui.spinner();
            }
            Feed::Changed => {
                ui.colored_label(
                    WARNING,
                    if self.preview {
                        "Project changed. Close this view and reload the saved project before reconnecting."
                    } else {
                        "Project changed. Press F5 to reload, then regenerate the configuration."
                    },
                );
            }
            Feed::Failed => muted(
                ui,
                "Could not read local activity. Desktop will retry automatically.",
            ),
            Feed::Sessions(items) if items.is_empty() => {
                muted(
                    ui,
                    "Older sessions expire. Run a local check or ask your client to read evidence.",
                );
            }
            Feed::Sessions(items) => {
                muted(
                    ui,
                    "Clients report their own labels. Only tool names, timing and outcomes appear.",
                );
                let (rows, idle) = activity_rows(items);
                for session in rows {
                    let same_client = items
                        .iter()
                        .any(|other| other.client == session.client && other.id != session.id);
                    session_row(ui, session, same_client);
                }
                for (label, count) in idle {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(label).font(semibold(ui, 15.)));
                        let noun = if count == 1 { "session" } else { "sessions" };
                        muted(ui, &format!("{count} idle {noun}"));
                    });
                }
            }
        }
    }
}
fn client_label(client: Client) -> &'static str {
    match client {
        Client::Codex => "Codex",
        Client::Claude => "Claude",
        Client::Antigravity => "Antigravity",
        Client::LocalCheck => "Local check",
    }
}

fn activity_rows(
    items: &[Session],
) -> (
    Vec<&Session>,
    std::collections::BTreeMap<&'static str, usize>,
) {
    let mut rows = Vec::new();
    let mut idle = std::collections::BTreeMap::new();
    for s in items {
        if !s.closed && s.active.is_none() && s.recent.is_empty() && s.client != Client::LocalCheck
        {
            *idle.entry(client_label(s.client)).or_default() += 1;
        } else {
            rows.push(s);
        }
    }
    // Heartbeats must never reorder cards.
    rows.sort_by_key(|s| {
        let event = s
            .active
            .as_ref()
            .map(|c| c.started_ms)
            .or_else(|| s.recent.first().map(|c| c.finished_ms))
            .unwrap_or_default();
        (s.active.is_none(), std::cmp::Reverse(event), &s.id)
    });
    (rows, idle)
}

fn tool_name(tool: Tool) -> &'static str {
    match tool {
        Tool::ExplainEvidence => "Explain evidence",
        Tool::NextExperiment => "Next experiment",
        Tool::Research => "Research",
    }
}
fn session_row(ui: &mut Ui, s: &Session, same_client: bool) {
    let now = activity::now_ms();
    let age = |time| now.saturating_sub(time) / 1000;
    let label = client_label(s.client);
    Frame::new()
        .fill(CANVAS)
        .inner_margin(12)
        .corner_radius(6.)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(label).font(semibold(ui, 15.)));
                if same_client {
                    let digest = sledgehammer_discover::naming::file_sha256(s.id.as_bytes());
                    ui.monospace(format!("#{}", &digest[..6]));
                }
                if s.closed {
                    muted(ui, "Ended");
                } else if let Some(call) = &s.active {
                    ui.spinner();
                    ui.colored_label(
                        ACCENT,
                        format!(
                            "Running   ·   {}   ·   {} s",
                            tool_name(call.tool),
                            age(call.started_ms)
                        ),
                    );
                } else {
                    muted(ui, "Idle");
                }
                muted(ui, &format!("Updated {} s ago", age(s.updated_ms)));
            });
            for event in &s.recent {
                ui.horizontal_wrapped(|ui| {
                    ui.label(tool_name(event.tool));
                    match event.outcome {
                        Outcome::Succeeded => ui.colored_label(ACCENT, "Succeeded"),
                        Outcome::Refused => ui.colored_label(WARNING, "Refused"),
                    };
                    muted(
                        ui,
                        &format!(
                            "{} ms   ·   {} s ago",
                            event.elapsed_ms,
                            age(event.finished_ms)
                        ),
                    );
                });
            }
        });
}

impl Desktop {
    pub(super) fn activity_dialog(&mut self, ctx: &Context) {
        if !self.monitor.preview {
            return;
        }
        let Some(s) = self.snapshot.as_ref() else {
            self.monitor.preview = false;
            return;
        };
        if self.open_dialog || self.runner.busy() || self.synthetic {
            self.monitor.preview = false;
            return;
        }
        let mut close = false;
        let mut setup = false;
        let modal = egui::Modal::new("activity-preview".into()).show(ctx, |ui| {
            let size = ctx.screen_rect().size();
            ui.set_width((size.x - 64.).clamp(240., 500.));
            ui.heading("MCP activity");
            ui.add(egui::Label::new(&s.exe).truncate())
                .on_hover_text(&s.exe);
            ui.horizontal_wrapped(|ui| {
                let button = ui.button("Close");
                if self.monitor.focus_close {
                    button.request_focus();
                    self.monitor.focus_close = false;
                }
                close = button.clicked();
                setup = ui
                    .add_enabled(!self.pending, egui::Button::new("Assistant setup"))
                    .clicked();
            });
            egui::ScrollArea::vertical()
                .id_salt("activity-feed")
                .max_height((size.y - 220.).clamp(96., 380.))
                .auto_shrink([false, true])
                .show(ui, |ui| self.monitor.show(ui));
        });
        if close || modal.should_close() || setup {
            self.monitor.preview = false;
        }
        if setup {
            if self.local && self.request.view == View::Assistant {
                self.runner.visible = false;
                self.hide_patch();
            } else {
                self.switch(View::Assistant);
            }
        }
    }

    pub(super) fn assistant(&mut self, ui: &mut Ui) {
        if matches!(self.monitor.feed, Feed::Changed) {
            self.monitor.show(ui);
            return;
        }
        muted(
            ui,
            "Preview a read-only MCP connection. Clients may share evidence with providers.",
        );
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
            ui.label(RichText::new("Client").font(semibold(ui, 15.)));
            for (key, label) in [
                ("codex", "Codex"),
                ("claude", "Claude"),
                ("antigravity", "Antigravity"),
            ] {
                if ui
                    .add(
                        egui::Button::new(label)
                            .selected(self.draft == key)
                            .min_size(egui::vec2(88., CONTROL_HEIGHT)),
                    )
                    .clicked()
                    && self.draft != key
                {
                    self.draft = key.into();
                    changed = true;
                }
            }
        });
        changed |= ui
            .checkbox(
                &mut self.options.desktop_activity,
                "Show tool activity in Desktop",
            )
            .changed();
        if changed {
            self.cancel();
            self.request.input.clear();
            self.error = None;
        }
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
            if ui
                .add_enabled_ui(!self.draft.is_empty() && !self.pending, |ui| {
                    primary(ui, "Preview configuration")
                })
                .inner
                .clicked()
            {
                action = Some(self.draft.clone());
            }
            if ui
                .add_enabled(
                    self.options.desktop_activity && !self.pending,
                    egui::Button::new("Run local check").min_size(egui::vec2(0., CONTROL_HEIGHT)),
                )
                .on_disabled_hover_text("Enable activity to test the local MCP process")
                .clicked()
            {
                action = Some("local-check".into());
            }
        });
        muted(
            ui,
            "Preview leaves settings unchanged. Enable activity to test the local helper. The check reads \
             project evidence and writes short-lived status without a provider.",
        );
        if let Some(input) = action {
            self.request.input = input;
            self.request.options = self.options.clone();
            self.fetch();
        }
        if self.pending && self.reading_page {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Waiting for the local helper…");
            });
        } else if let Some(reason) = &self.error {
            ui.colored_label(WARNING, reason);
        } else if !self.request.input.is_empty() && self.request.options == self.options {
            if let Some(page) = self.snapshot.as_ref().map(|s| &s.page) {
                if self.request.input == "local-check" {
                    ui.label(RichText::new(&page.headline).font(semibold(ui, 17.)));
                    muted(ui, &page.note);
                } else if self.request.input == self.draft {
                    if let Some((title, config)) = page.rows.first() {
                        ui.label(RichText::new(&page.headline).font(semibold(ui, 17.)));
                        muted(ui, &page.note);
                        if ui.button("Copy configuration").clicked() {
                            ui.ctx().copy_text(config.clone());
                        }
                        ui.collapsing(title, |ui| {
                            ui.add(egui::Label::new(RichText::new(config).monospace()).wrap());
                        });
                        muted(
                            ui,
                            if self.draft == "antigravity" {
                                "Merge into .agents/mcp_config.json or ~/.gemini/config/mcp_config.json and reload with /mcp."
                            } else {
                                "Replace the snippet and restart the client. Ask it to explain evidence from this project."
                            },
                        );
                    }
                }
            }
        }
        self.monitor.show(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_groups_leave_running_work_and_recent_checks_visible() {
        let empty = Session {
            id: "idle".into(),
            client: Client::Codex,
            updated_ms: 90,
            closed: false,
            active: None,
            recent: vec![],
        };
        let mut items = vec![empty.clone(); 12];
        items.push(Session {
            client: Client::Antigravity,
            ..empty.clone()
        });
        items.push(Session {
            active: Some(activity::Call {
                tool: Tool::Research,
                started_ms: 1,
            }),
            id: "running".into(),
            ..empty.clone()
        });
        for (id, finished_ms, updated_ms) in [("old", 4, 99), ("b", 8, 13), ("a", 8, 11)] {
            items.push(Session {
                id: id.into(),
                client: Client::LocalCheck,
                closed: true,
                updated_ms,
                recent: vec![activity::Completion {
                    tool: Tool::ExplainEvidence,
                    finished_ms,
                    elapsed_ms: 1,
                    outcome: Outcome::Succeeded,
                }],
                ..empty.clone()
            });
        }
        let (rows, idle) = activity_rows(&items);
        assert_eq!(idle["Codex"], 12);
        assert_eq!(idle["Antigravity"], 1);
        assert_eq!(
            rows.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            ["running", "a", "b", "old"]
        );
    }

    #[test]
    fn invalidated_replies_and_old_feeds_are_not_shown() {
        let ctx = Context::default();
        let mut monitor = Monitor::new(&ctx);
        let (tx, rx) = mpsc::sync_channel(1);
        monitor.replies = rx;
        tx.send(Reply {
            generation: monitor.generation,
            started: Instant::now(),
            feed: Feed::Sessions(Vec::new()),
        })
        .unwrap();
        monitor.reset();
        monitor.poll(&ctx, None);
        assert_eq!(monitor.status(), "Activity unavailable");
        monitor.feed = Feed::Changed;
        assert_eq!(monitor.status(), "Reload project");
        monitor.feed = Feed::Failed;
        assert_eq!(monitor.status(), "Activity unreadable");
    }
}
