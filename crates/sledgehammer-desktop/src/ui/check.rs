//! Presentation of the explicit local framework check. Only the validated
//! response returned by the reader can produce the matched state.
use super::*;

impl Desktop {
    pub(super) fn framework_check(&mut self, ui: &mut Ui) {
        let Some(profile) = self.snapshot.as_ref().and_then(check_profile) else {
            muted(
                ui,
                "No installed framework check is available for this project.",
            );
            return;
        };
        let action = format!("Check {}", profile.framework_name);
        muted(
            ui,
            "Verify the indexed build and framework files locally. The game stays closed.",
        );
        let enter = review::path_row(
            ui,
            &format!("{} or game folder", profile.exe),
            &mut self.draft,
            false,
            &format!("Paste a path or browse for {}", profile.exe),
        );
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
            let ready = !self.draft.trim().is_empty() && !self.pending;
            if ui
                .add_enabled_ui(ready, |ui| primary(ui, &action))
                .inner
                .clicked()
                || (ready && enter)
            {
                self.request.input.clone_from(&self.draft);
                self.fetch();
            }
            let selection = self
                .draft
                .trim()
                .trim_matches('"')
                .trim_end_matches(['/', '\\']);
            if let Some(name) = selection
                .rsplit(['/', '\\'])
                .next()
                .filter(|s| !s.is_empty())
            {
                ui.add(egui::Label::new(RichText::new(name).color(DIM).size(14.)).truncate())
                    .on_hover_text(selection);
            }
        });
        if self.request.input.is_empty() {
            return;
        }
        if self.request.input != self.draft {
            muted(
                ui,
                "The path changed. Run the check again to see results for this selection.",
            );
            return;
        }
        if self.pending && self.reading_page {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Checking framework files…");
            });
            return;
        }
        if let Some(reason) = &self.error {
            Frame::new()
                .inner_margin(16)
                .corner_radius(8.)
                .fill(Color32::from_rgb(255, 243, 231))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Check incomplete")
                            .color(WARNING)
                            .strong()
                            .size(18.),
                    );
                    ui.label(reason);
                });
            return;
        }
        let Some(page) = self.snapshot.as_ref().map(|s| &s.page) else {
            return;
        };
        if page.headline.is_empty() {
            return;
        }
        ui.add_space(8.);
        if page.rows.is_empty() {
            ui.strong(&page.headline);
            muted(ui, &page.note);
            return;
        }
        banner(ui, &page.headline, &page.note);
        let summary = |key: &str| !key.ends_with("SHA-256") && key != "Project revision";
        for (name, value) in page.rows.iter().filter(|(k, _)| summary(k)) {
            ui.horizontal_top(|ui| {
                let width = (ui.available_width() * 0.36).min(224.);
                ui.allocate_ui(egui::vec2(width, 0.), |ui| {
                    ui.set_width(width);
                    ui.label(RichText::new(name).font(semibold(ui, 15.)));
                });
                ui.add(egui::Label::new(value).wrap());
            });
        }
        ui.separator();
        ui.collapsing("Hashes and project revision", |ui| {
            for (name, value) in page.rows.iter().filter(|(k, _)| !summary(k)) {
                ui.horizontal(|ui| {
                    ui.strong(name);
                    if ui
                        .small_button("Copy")
                        .on_hover_text(format!("Copy {name}"))
                        .clicked()
                    {
                        ui.ctx().copy_text(value.clone());
                    }
                });
                ui.add(egui::Label::new(RichText::new(value).monospace()).wrap());
            }
        });
    }
}
