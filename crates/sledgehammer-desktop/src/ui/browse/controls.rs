use super::*;

pub(super) fn enter(ui: &Ui, field: &egui::Response) -> bool {
    field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}
fn segment<T: Copy + Eq>(ui: &mut Ui, selected: &mut T, values: &[(T, &str)]) -> bool {
    let mut clicked = false;
    Frame::new()
        .fill(Color32::from_rgb(234, 240, 246))
        .corner_radius(7.)
        .inner_margin(3)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.;
                ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
                ui.spacing_mut().button_padding.y = 3.;
                for &(value, title) in values {
                    let active = value == *selected;
                    let text = RichText::new(title)
                        .font(semibold(ui, 14.))
                        .color(if active { Color32::WHITE } else { INK });
                    let button = egui::Button::new(text)
                        .selected(active)
                        .fill(if active { TEAL } else { Color32::TRANSPARENT })
                        .stroke(egui::Stroke::NONE)
                        .corner_radius(5.);
                    let response = ui.add(button);
                    if response.hovered() || response.has_focus() {
                        ui.painter().rect_stroke(
                            response.rect,
                            5.,
                            egui::Stroke::new(1_f32, ACCENT),
                            egui::StrokeKind::Inside,
                        );
                    }
                    if response.clicked() {
                        *selected = value;
                        clicked = true;
                    }
                }
            });
        });
    clicked
}
impl Desktop {
    pub(in crate::ui) fn browse_keys(&mut self, ctx: &Context) {
        if matches!(
            self.request.view,
            View::Overview | View::Investigate | View::Jobs | View::Search | View::Evidence
        ) && ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, Key::F))
        {
            self.browse.focus_query = true;
        }
        if !ctx.input_mut(|i| i.consume_key(egui::Modifiers::ALT, Key::ArrowLeft)) {
            return;
        }
        match self.request.view {
            View::Investigate if !self.request.input.is_empty() => self.clear_query(),
            View::Evidence => {
                if let Some(origin) = self.browse.origin.take() {
                    self.switch(origin);
                } else if let Some((prior, _)) = &self.browse.active.directory {
                    self.draft.clone_from(&prior.input);
                    self.browse.active.mode = EvidenceMode::Browse;
                    self.read_page(prior.clone());
                } else if opaque(&self.request) {
                    self.clear_query();
                }
            }
            _ => {}
        }
    }
    pub(super) fn submit_query(&mut self) {
        let mut q = self.fresh();
        let input = self.draft.trim();
        match q.view {
            View::Overview | View::Jobs => q.filter = input.into(),
            View::Investigate => {
                if input.is_empty() {
                    self.error = Some("Enter an RVA such as 0x1030 or a full location ID.".into());
                    return;
                }
                q.input = input.into();
            }
            View::Search => {
                q.contains = self.browse.active.contains;
                if !q.contains && input.is_empty() {
                    self.error =
                        Some("Enter a name or choose Contains to browse all names.".into());
                    return;
                }
                q.input = input.into();
            }
            View::Evidence => {
                q.evidence_mode = self.browse.active.mode;
                if q.evidence_mode != EvidenceMode::Browse && input.is_empty() {
                    self.error =
                        Some("Enter an evidence key or a function location to look up.".into());
                    return;
                }
                q.input = input.into();
            }
            _ => return,
        }
        self.read_page(q);
    }
    fn clear_query(&mut self) {
        self.cancel();
        self.error = None;
        self.draft.clear();
        match self.request.view {
            View::Investigate => self.go(self.investigation.resume.max(1), self.request.limit),
            View::Evidence => {
                self.browse.active.mode = EvidenceMode::Browse;
                self.submit_query();
            }
            View::Search => {
                // The request represents the committed query. The selected mode belongs to the draft.
                self.request = self.fresh();
                self.request.input.clear();
                self.request.contains = false;
                self.history.clear();
                let active = &mut self.browse.active;
                *active = Active {
                    contains: active.contains,
                    ..Default::default()
                };
                if let Some(s) = &mut self.snapshot {
                    s.page = Default::default();
                }
            }
            _ => self.submit_query(),
        }
    }
    fn empty_inputs(&mut self, ui: &mut Ui, view: View) {
        let Some(s) = &self.snapshot else { return };
        let (heading, guide) = match (&s.report, view) {
            (_, View::Evidence) => (
                "No observations in this revision",
                "No observation file was imported. Evidence shows which requests, functions and fields are linked by source records.",
            ),
            (ResultReport::Missing, _) => (
                "No investigation report",
                "Open a published project or create a report from recordings.",
            ),
            (ResultReport::Invalid(_), _) => (
                "Investigation report unavailable",
                "Reload to check the saved report. If it is still unavailable, review the inputs in Project setup.",
            ),
            _ if s.overview.sessions == 0 => (
                "No recordings in this revision",
                "Select a Recordings folder to build an activity queue.",
            ),
            _ => (
                "No sampled locations",
                "These recordings contain no indexed locations for the queue. Check the recorded build and selected files.",
            ),
        };
        ui.add_space(8.);
        Frame::new()
            .fill(TINT)
            .inner_margin(16)
            .corner_radius(8.)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new(heading).font(semibold(ui, 19.)).color(ACCENT));
                ui.label(guide);
                muted(
                    ui,
                    concat!("Choose files under Advanced inputs in Project setup. ",
                "When resuming, select the original recordings again to keep their activity."),
                );
                ui.add_space(6.);
                ui.horizontal_wrapped(|ui| {
                    if self.has_queue() && primary(ui, "Browse investigations").clicked() {
                        self.switch(View::Investigate);
                    }
                    if ui
                        .add_enabled(!self.synthetic, egui::Button::new("Open project setup"))
                        .clicked()
                    {
                        self.cancel();
                        self.runner.show(&self.request.root);
                    }
                    if ui.button("Search names").clicked() {
                        self.switch(View::Search);
                    }
                });
            });
    }
    pub(super) fn query_controls(&mut self, ui: &mut Ui) -> bool {
        let q = &self.request;
        let view = q.view;
        let (title, hint, action) = match view {
            View::Overview => ("Source inventory", "Filter all source paths", "Filter"),
            View::Jobs => ("Checkpoints", "Filter all jobs by name or state", "Filter"),
            View::Investigate => {
                if !self.has_queue() {
                    self.empty_inputs(ui, view);
                    return false;
                }
                if q.input.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        let hint = if ui.available_width() < 600. {
                            "Recording activity"
                        } else {
                            "Recording activity · Select a location to see the next check."
                        };
                        muted(ui, hint);
                        ui.menu_button("About counts", |ui| {
                            ui.set_max_width(320.);
                            ui.label(concat!(
                                "Leaf counts where samples landed. ",
                                "Stack counts appearances anywhere on the stack, including the leaf. ",
                                "Sessions counts recordings with either kind of hit. ",
                                "Windows counts sampling windows with a leaf hit. ",
                                "Typed counts source observations."
                            ));
                        });
                    });
                    self.queue_controls(ui);
                } else if ui.button("Back to queue").clicked() {
                    self.clear_query();
                    return false;
                }
                ("Find a location", "0x1030 or full build+RVA ID", "Find")
            }
            View::Search => {
                ui.horizontal_wrapped(|ui| {
                    segment(
                        ui,
                        &mut self.browse.active.contains,
                        &[(false, "Exact"), (true, "Contains")],
                    );
                    muted(ui, "Names and aliases across indexed modules");
                });
                ("Name or alias", "Enter a name, e.g. Update", "Search")
            }
            View::Evidence => {
                if let Some(origin) = self.browse.origin {
                    let label = if origin == View::Search {
                        "Back to search"
                    } else {
                        "Back to investigations"
                    };
                    if ui.button(label).clicked() {
                        self.browse.origin = None;
                        self.switch(origin);
                        return false;
                    }
                }
                if !self.snapshot.as_ref().is_some_and(|s| s.observations) {
                    self.empty_inputs(ui, view);
                    return false;
                }
                let old = self.browse.active.mode;
                let clicked = ui
                    .horizontal_wrapped(|ui| {
                        segment(
                            ui,
                            &mut self.browse.active.mode,
                            &[
                                (EvidenceMode::Browse, "Browse keys"),
                                (EvidenceMode::Key, "Exact key"),
                                (EvidenceMode::Function, "Function"),
                            ],
                        )
                    })
                    .inner;
                let mode = self.browse.active.mode;
                let hint = match mode {
                    EvidenceMode::Browse => {
                        "Search keys or localized messages. Choose Explain key to inspect sources."
                    }
                    EvidenceMode::Key => {
                        "Enter a key to compare supporting and conflicting records."
                    }
                    EvidenceMode::Function => {
                        "Enter a location in the main executable to see routes, calls and effects."
                    }
                };
                muted(ui, hint);
                if mode != old {
                    // A response for a different editor must never populate the new mode.
                    if self.reading_page && (self.pending || self.browse.attempt.is_some()) {
                        self.cancel();
                    }
                    self.error = None;
                    self.draft.clear();
                }
                if clicked && mode == EvidenceMode::Browse {
                    let committed = self.request.evidence_mode == EvidenceMode::Browse
                        && self.snapshot.as_ref().is_some_and(|s| {
                            !s.page.headline.is_empty()
                                || !s.page.grid.is_empty()
                                || !s.page.rows.is_empty()
                        });
                    if committed {
                        if old != mode {
                            self.draft.clone_from(&self.request.input);
                            self.browse.active.directory = None;
                        }
                    } else if old != mode
                        || (!self.pending && self.draft.is_empty() && self.error.is_none())
                    {
                        if let Some((prior, _)) = &self.browse.active.directory {
                            self.draft.clone_from(&prior.input);
                            self.read_page(prior.clone());
                        } else {
                            self.clear_query();
                        }
                        return false;
                    }
                }
                if mode == EvidenceMode::Browse {
                    let mut group = self.request.filter.as_str();
                    if segment(
                        ui,
                        &mut group,
                        &[("", "All"), ("functions", "Functions"), ("text", "Text")],
                    ) && group != self.request.filter
                    {
                        let mut q = self.fresh();
                        q.evidence_mode = EvidenceMode::Browse;
                        q.filter = group.into();
                        q.input = self.draft.trim().into();
                        self.read_page(q);
                        return false;
                    }
                }
                match mode {
                    EvidenceMode::Browse => (
                        "Observation keys",
                        "Filter keys or localized messages",
                        "Filter",
                    ),
                    EvidenceMode::Key => {
                        ("Evidence key", "Paste a key from Browse keys", "Explain")
                    }
                    EvidenceMode::Function => (
                        "Function location",
                        "0x1030 or full build+RVA ID",
                        "Find evidence",
                    ),
                }
            }
            _ => return true,
        };
        let mut submit = false;
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.;
            let l = ui.label(RichText::new(title).strong());
            let action_width = if action == "Find evidence" { 138. } else { 88. };
            let width = (ui.available_width() - action_width - 70. - 16. - 18.).max(90.);
            let field = ui
                .add(
                    project_input(&mut self.draft)
                        .hint_text(hint)
                        .desired_width(width)
                        .char_limit(4096),
                )
                .labelled_by(l.id);
            if std::mem::take(&mut self.browse.focus_query) {
                field.request_focus();
                field.scroll_to_me(None);
            }
            let button = home::primary_sized(ui, action, action_width);
            submit = button.clicked() || enter(ui, &field);
            clear = ui
                .add_sized([70., CONTROL_HEIGHT], egui::Button::new("Clear"))
                .clicked();
        });
        if clear {
            self.clear_query();
        } else if submit {
            self.submit_query();
        }
        let q = &self.request;
        if view == View::Search
            && self.draft.is_empty()
            && !self.pending
            && (!q.contains || !q.input.is_empty())
            && ui.button("Browse all names").clicked()
        {
            self.browse.active.contains = true;
            self.submit_query();
            return false;
        }
        let q = &self.request;
        let query = if matches!(view, View::Overview | View::Jobs) {
            &q.filter
        } else {
            &q.input
        };
        if self.pending
            || self.error.is_some()
            || self.draft.trim() != query
            || (view == View::Evidence && q.evidence_mode != self.browse.active.mode)
            || (view == View::Search && q.contains != self.browse.active.contains)
        {
            let kind = match view {
                View::Search if q.contains => "Contains",
                View::Search => "Exact",
                View::Evidence if q.evidence_mode == EvidenceMode::Function => "Function",
                View::Evidence if opaque(q) => "Exact key",
                View::Evidence => "Key directory",
                View::Investigate if q.input.is_empty() => "Activity queue",
                View::Investigate => "Location",
                _ => "Filter",
            };
            if self
                .snapshot
                .as_ref()
                .is_some_and(|s| s.page.total > 0 || !s.page.headline.is_empty())
            {
                let text = format!(
                    "Showing   ·   {kind}   ·   {}",
                    if query.is_empty() { "All" } else { query }
                );
                ui.add(egui::Label::new(RichText::new(&text).color(DIM)).truncate())
                    .on_hover_text(text);
            }
        }
        true
    }
}
