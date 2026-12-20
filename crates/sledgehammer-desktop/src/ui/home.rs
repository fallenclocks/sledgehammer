use super::*;

pub(super) fn card() -> Frame {
    Frame::new()
        .fill(Color32::WHITE)
        .stroke(egui::Stroke::new(1_f32, LINE))
        .corner_radius(10.)
        .inner_margin(18)
}
pub(crate) fn primary(ui: &mut Ui, text: &str) -> egui::Response {
    primary_sized(ui, text, 0.)
}

pub(super) fn primary_sized(ui: &mut Ui, text: &str, width: f32) -> egui::Response {
    let response = ui
        .scope(|ui| {
            ui.spacing_mut().button_padding = egui::vec2(13., 6.);
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = TEAL;
            widgets.hovered.weak_bg_fill = Color32::from_rgb(7, 108, 101);
            widgets.active.weak_bg_fill = Color32::from_rgb(6, 86, 81);
            ui.add(
                egui::Button::new(
                    RichText::new(text)
                        .font(semibold(ui, 14.))
                        .color(Color32::WHITE),
                )
                .wrap()
                .stroke(egui::Stroke::NONE)
                .corner_radius(6.)
                .min_size(egui::vec2(width, CONTROL_HEIGHT)),
            )
        })
        .inner;
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(2.),
            7.,
            egui::Stroke::new(1.5_f32, ACCENT),
            egui::StrokeKind::Outside,
        );
    }
    response
}
fn status(ui: &mut Ui, label: &str, color: Color32) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(8., 8.), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 4., color);
        ui.add(egui::Label::new(RichText::new(label).size(13.).strong().color(color)).truncate())
            .on_hover_text(data::clipped(label));
    });
}

impl Desktop {
    pub(super) fn show_home(&mut self) {
        self.hide_patch();
        self.runner.visible = false;
        self.local = false;
        self.home = true;
        self.cancel();
        self.queue(Work::Cards);
    }
    pub(super) fn dialog(&mut self) {
        if self.choices.is_none() && !self.monitor.preview && !self.synthetic && !self.runner.busy()
        {
            self.cancel();
            self.open_dialog = true;
            self.focus_path = true;
        }
    }
    pub(super) fn choice_dialog(&mut self, ctx: &Context) {
        let Some((forms, _)) = &self.choices else {
            return;
        };
        let mut selected = None;
        let mut cancel = false;
        let modal = egui::Modal::new("profile-choice".into()).show(ctx, |ui| {
            let size = ctx.screen_rect().size();
            ui.set_width((size.x - 64.).clamp(240., 520.));
            let executables = forms.first().is_some_and(|s| s.executable_choice().is_some());
            if executables {
                ui.heading("Choose a game executable");
                muted(ui, "Select the game file to review in Project setup. Paths are relative to the folder you opened.");
            } else {
                ui.heading("Choose a profile");
                muted(ui, "Select the profile to review in Project setup.");
            }
            cancel = ui.button("Cancel").clicked();
            egui::ScrollArea::vertical()
                .max_height((size.y - 210.).clamp(90., 380.))
                .show(ui, |ui| {
                    for (index, form) in forms.iter().enumerate() {
                        let label = if executables {
                            form.choice_label()
                        } else {
                            data::clipped(&form.choice_label())
                        };
                        let response = ui.add(egui::Button::new(label).wrap());
                        if response.gained_focus() {
                            response.scroll_to_me(None);
                        }
                        if response.clicked() {
                            selected = Some(index);
                        }
                    }
                });
        });
        if cancel || modal.should_close() {
            self.choices = None;
        } else if let Some(i) = selected {
            let (mut forms, drop) = self.choices.take().unwrap();
            let form = Box::new(forms.swap_remove(i));
            if let Some((root, relative)) = form.executable_choice() {
                self.queue(Work::SelectExecutable(
                    root.to_owned(),
                    relative.to_owned(),
                    drop,
                ));
            } else if drop {
                if let Err(reason) = self.runner.configure_drop(form) {
                    self.open_error = Some(reason);
                }
            } else {
                self.hide_patch();
                self.runner.configure(form);
            }
        }
    }
    fn title_card(
        &mut self,
        ui: &mut Ui,
        description: &Result<serde_json::Value, String>,
        duplicate: bool,
    ) {
        let details = description.as_ref().ok();
        let field = |key: &str| details.and_then(|d| d[key].as_str()).unwrap_or_default();
        let slug = field("slug");
        let title = field("title");
        let name = field("framework_name");
        if slug.is_empty() || name.is_empty() || title.is_empty() {
            let reason = description
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("Missing profile details");
            card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.colored_label(WARNING, "Setup needs attention");
                ui.add(egui::Label::new(reason.chars().take(180).collect::<String>()).wrap())
                    .on_hover_text(data::clipped(reason));
            });
            return;
        }
        let forest = field("theme") == "forest";
        let mode = field("mode");
        let label = if mode.is_empty() {
            name.to_uppercase()
        } else {
            format!("{name}    /    {mode}").to_uppercase()
        };
        let button = if mode.is_empty() {
            format!("Set up {name}")
        } else {
            format!("Set up {name} · {mode}")
        };
        let suffix = if duplicate {
            format!(" · {slug}")
        } else {
            String::new()
        };
        let button = format!("{button}{suffix}");
        let choose = format!("Choose {}", field("exe"));
        let existing = details
            .and_then(|d| d["existing_project"].as_str())
            .map(PathBuf::from);
        let (state, color) = if existing.is_some() {
            ("Saved project available", ACCENT)
        } else if details.is_some_and(|d| d["missing_pair"] == true) {
            ("Reopen the framework manifest", WARNING)
        } else if details.is_some_and(|d| d["size_bytes"].is_number() && d["ready"] != true) {
            ("Choose a project folder", DIM)
        } else if details.is_some_and(|d| d["ready"] == true && d["context"] == false) {
            ("Ready without framework files", WARNING)
        } else if details.is_some_and(|d| d["ready"] == true) {
            ("Ready to set up", ACCENT)
        } else if field("exe").is_empty() || details.is_some_and(|d| d["provisional"] == true) {
            ("Waiting for game files", WARNING)
        } else {
            (choose.as_str(), DIM)
        };
        card().inner_margin(0).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            art::landscape(ui, forest);
            Frame::new().inner_margin(16).show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(&label).size(12.).strong().color(if forest {
                        ACCENT
                    } else {
                        Color32::from_rgb(150, 67, 38)
                    }))
                    .truncate(),
                )
                .on_hover_text(data::clipped(&label));
                ui.add(
                    egui::Label::new(
                        RichText::new(title)
                            .size(if ui.available_width() < 250. {
                                18.
                            } else {
                                21.
                            })
                            .strong(),
                    )
                    .truncate(),
                )
                .on_hover_text(data::clipped(title));
                status(ui, state, color);
                ui.add_space(4.);
                ui.horizontal_wrapped(|ui| {
                    if let Some(path) = existing {
                        if primary(ui, &format!("Open project{suffix}"))
                            .on_hover_text(data::clipped(&path.display().to_string()))
                            .clicked()
                        {
                            self.open(path);
                        }
                        if ui.button(format!("Setup{suffix}")).clicked() {
                            self.queue(Work::Preset(slug.into()));
                        }
                    } else if primary(ui, &button)
                        .on_hover_text(data::clipped(&button))
                        .clicked()
                    {
                        self.queue(Work::Preset(slug.into()));
                    }
                });
            });
        });
    }
    pub(super) fn home(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Guided workspace").size(24.).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Open existing…").clicked() {
                    self.dialog();
                }
            });
        });
        muted(
            ui,
            "Point Sledgehammer at a game to analyze it, track modding goals, or check a game update.",
        );
        ui.add_space(6.);
        ui.horizontal_wrapped(|ui| {
            if primary(ui, "Start a project")
                .on_hover_text("Point Sledgehammer at any game .exe or install folder to begin.")
                .clicked()
            {
                self.queue(Work::Preset("custom".into()));
            }
            if ui
                .button("Continue a question")
                .on_hover_text("Reopen a saved project to continue investigating modding goals.")
                .clicked()
            {
                self.dialog();
            }
            if ui
                .button("Check a game update")
                .on_hover_text("Open a saved project or new game build to compare Build N -> N+1.")
                .clicked()
            {
                self.dialog();
            }
        });
        ui.add_space(8.);
        if let Some(cards) = self.cards.take() {
            if cards.is_empty() {
                muted(ui,"No framework profiles found. Open sledgehammer.toml or its folder, or start a Custom project.");
            }
            let mut counts = std::collections::HashMap::new();
            let key = |item: &serde_json::Value| {
                (
                    item["framework_name"]
                        .as_str()
                        .unwrap_or_default()
                        .to_lowercase(),
                    item["mode"].as_str().unwrap_or_default().to_lowercase(),
                )
            };
            for item in cards.iter().flatten() {
                counts
                    .entry(key(item))
                    .or_insert_with(std::collections::HashSet::new)
                    .insert(item["slug"].as_str());
            }
            let columns = if ui.available_width() < 510. { 1 } else { 2 };
            for (i, row) in cards.chunks(columns).enumerate() {
                ui.push_id(i, |ui| {
                    ui.columns(row.len(), |cols| {
                        for (col, item) in cols.iter_mut().zip(row) {
                            let duplicate = item.as_ref().is_ok_and(|v| counts[&key(v)].len() > 1);
                            self.title_card(col, item, duplicate);
                        }
                    })
                });
            }
            self.cards = Some(cards);
        } else if !self.pending {
            muted(
                ui,
                "Open sledgehammer.toml or its folder to review a framework profile.",
            );
        }
        ui.add_space(8.);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                if ui.button("Open framework…").clicked() {
                    self.dialog();
                }
                if ui.button("Custom project").clicked() {
                    self.queue(Work::Preset("custom".into()));
                }
                muted(ui, "Choose a different executable or scan a folder.");
            });
        });
        ui.add_space(12.);
        eyebrow(ui, "OPEN OR DROP FILES");
        card().inner_margin(16).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            for (name, hint) in [
                (
                    "Saved project",
                    "Open the generated project.json or its containing folder.",
                ),
                (
                    "Game files",
                    "Drop a game .exe or its installation folder to start setup.",
                ),
                (
                    "Framework source",
                    "Drop sledgehammer.toml or its source folder. No project.json is needed.",
                ),
            ] {
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(148., 20.),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new(name).size(14.).strong());
                        },
                    );
                    muted(ui, hint);
                });
            }
        });
        ui.add_space(4.);
        muted(
            ui,
            "Ctrl+O to paste a path or browse. Opening files never starts an offline run.",
        );
    }
}
