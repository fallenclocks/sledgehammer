//! Human-readable summaries with complete identifiers available on demand.
use super::*;

pub(super) fn copy(ui: &mut Ui, label: &str, value: &str) {
    let id = ui.make_persistent_id(("copy", label, value));
    let now = ui.input(|i| i.time);
    let copied = ui
        .data(|d| d.get_temp::<f64>(id))
        .is_some_and(|until| until > now);
    let width = ui
        .painter()
        .layout_no_wrap(label.into(), semibold(ui, 14.), INK)
        .size()
        .x
        + 20.;
    let text = if copied { "Copied" } else { label };
    let button = egui::Button::new(
        RichText::new(text)
            .font(semibold(ui, 14.))
            .color(if copied { ACCENT } else { INK }),
    )
    .min_size(egui::vec2(width, CONTROL_HEIGHT));
    if ui.add(button).on_hover_text(data::clipped(value)).clicked() {
        ui.ctx().copy_text(value.into());
        ui.data_mut(|d| d.insert_temp(id, now + 1.4));
        ui.ctx().request_repaint();
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(1450));
    }
}

pub(super) fn location<'a>(value: &'a str, build: &str) -> Option<&'a str> {
    let (module, rva) = data::function_location(value)?;
    (module == build).then_some(rva)
}

fn short_ids(text: &str, build: &str) -> String {
    text.split_inclusive(|c: char| c.is_whitespace() || c == ',')
        .map(|word| {
            if build.len() == 64 && word.starts_with(build) && word[64..].starts_with("+0x") {
                format!("{}…{}", &word[..8], &word[64..])
            } else {
                word.to_owned()
            }
        })
        .collect()
}

pub(super) fn summary(ui: &mut Ui, items: &[(String, String)], build: &str, status: Option<&str>) {
    let (fill, ink) = match status {
        Some("supported_path") => (TINT, ACCENT),
        None | Some("localized_text") => (Color32::from_rgb(242, 246, 250), INK),
        Some(_) => (
            Color32::from_rgb(255, 247, 229),
            Color32::from_rgb(135, 78, 13),
        ),
    };
    Frame::new()
        .fill(fill)
        .corner_radius(7.)
        .inner_margin(10)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 4.;
            ui.spacing_mut().interact_size.y = 20.;
            let mut shortened = false;
            if let Some((_, outcome)) = items.iter().find(|(k, _)| k == "Outcome") {
                ui.label(RichText::new(outcome).font(semibold(ui, 16.)).color(ink));
            }
            if items.iter().any(|(_, v)| v.parse::<usize>().is_ok()) {
                ui.horizontal_wrapped(|ui| {
                    for (label, value) in items.iter().filter(|(_, v)| v.parse::<usize>().is_ok()) {
                        ui.label(
                            RichText::new(format!("{label}   {value}"))
                                .font(semibold(ui, 14.))
                                .color(INK),
                        );
                    }
                });
            }
            for (label, value) in items
                .iter()
                .filter(|(k, v)| k != "Outcome" && v.parse::<usize>().is_err())
            {
                let text = short_ids(value, build);
                shortened |= text != *value;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(106., 20.),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(106.);
                            ui.label(RichText::new(label).font(semibold(ui, 13.)).color(ACCENT));
                        },
                    );
                    ui.add(
                        egui::Label::new(RichText::new(text).size(14.))
                            .wrap()
                            .selectable(true),
                    )
                    .on_hover_text(value);
                });
            }
            if shortened {
                ui.collapsing("Full identifiers", |ui| {
                    for (name, value) in items.iter().filter(|(_, v)| short_ids(v, build) != *v) {
                        eyebrow(ui, name);
                        ui.add(egui::Label::new(value).wrap().selectable(true));
                    }
                });
            }
        });
}

pub(super) fn originals(ui: &mut Ui, page: &data::Results, index: usize, build: &str) {
    let Some(row) = page.grid.get(index) else {
        return;
    };
    let mut ids = row
        .facts
        .iter()
        .filter(|(k, value)| {
            (matches!(k.as_str(), "Subject" | "Object") && location(value, build).is_some())
                || matches!(
                    k.as_str(),
                    "Location" | "SHA-256" | "Record ID" | "Checkpoint"
                )
        })
        .peekable();
    if ids.peek().is_some() {
        ui.collapsing("Identifiers", |ui| {
            for (label, value) in ids {
                eyebrow(ui, label);
                ui.add(egui::Label::new(value).wrap().selectable(true));
            }
        });
    }
    if let Some((_, detail)) = page.rows.get(index).filter(|(_, v)| !v.is_empty()) {
        ui.collapsing(
            if detail.contains("[shortened]") {
                "Original detail preview"
            } else {
                "Original detail"
            },
            |ui| {
                copy(ui, "Copy detail", detail);
                ui.add(
                    egui::Label::new(RichText::new(detail).monospace())
                        .wrap()
                        .selectable(true),
                );
            },
        );
    }
}

pub(super) fn next_check(ui: &mut Ui, value: &str) {
    Frame::new()
        .fill(TINT)
        .corner_radius(7.)
        .inner_margin(11)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 3.;
            ui.label(
                RichText::new("Next check")
                    .font(semibold(ui, 14.))
                    .color(ACCENT),
            );
            ui.add(egui::Label::new(value).wrap().selectable(true));
        });
}

fn metrics(ui: &mut Ui, row: &GridRow) {
    let columns = [
        ("Leaf hits", 1),
        ("Stack hits", 2),
        ("Sessions", 3),
        ("Windows", 5),
        ("Typed", 4),
    ];
    ui.columns(columns.len(), |cells| {
        for (cell, (label, index)) in cells.iter_mut().zip(columns) {
            Frame::new()
                .fill(Color32::from_rgb(240, 245, 250))
                .inner_margin(8)
                .corner_radius(6.)
                .show(cell, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 2.;
                    ui.label(RichText::new(label).font(semibold(ui, 13.)).color(DIM));
                    let v = row.cells.get(index).map_or("—", String::as_str);
                    let value = v.parse().map(count).unwrap_or_else(|_| v.to_owned());
                    ui.add(
                        egui::Label::new(RichText::new(&value).font(semibold(ui, 19.)).color(INK))
                            .truncate(),
                    )
                    .on_hover_text(value);
                });
        }
    });
}

impl Desktop {
    pub(super) fn location_detail(&mut self, ui: &mut Ui) {
        let Some(s) = self.snapshot.as_ref() else {
            return;
        };
        let Some(row) = s.page.grid.first() else {
            return;
        };
        let location = row.key.as_deref().unwrap_or(&self.request.input);
        let mut evidence = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Location {location}"))
                    .font(semibold(ui, 20.))
                    .color(ACCENT),
            );
            copy(ui, "Copy location", location);
            if s.observations && project::location(location) == Some(location) {
                evidence = ui
                    .add_enabled(!self.pending, egui::Button::new("View evidence"))
                    .clicked();
            }
        });
        if let Some((_, text)) = row.facts.iter().find(|(k, _)| k == "Next check") {
            next_check(ui, text);
        }
        metrics(ui, row);
        ui.collapsing("How to check", |ui| {
            let count_at =
                |index: usize| row.cells.get(index).and_then(|n| n.parse::<usize>().ok());
            if count_at(3).is_some_and(|sessions| sessions > 1) {
                ui.label(concat!(
                    "Look for another explanation. Do the recordings share a menu, ",
                    "animation or background activity as well as the action?"
                ));
            } else {
                ui.label(concat!(
                    "Compare with another recording of the same scene without the action. ",
                    "A location that still appears may be doing background work."
                ));
            }
            if s.observations && count_at(4).is_some_and(|n| n > 0) {
                ui.label(concat!(
                    "Choose View evidence and compare the linked source records. ",
                    "Check whether any of them contradict your explanation."
                ));
            } else {
                ui.label(concat!(
                    "Samples show where time was spent. ",
                    "They cannot tell you what a location does on their own."
                ));
            }
        });
        for (label, value) in &row.facts {
            match label.as_str() {
                "Saved cue" | "Comparison" | "Direct citation" | "Further records" => {
                    ui.label(RichText::new(label).font(semibold(ui, 14.)));
                    ui.add(egui::Label::new(value).wrap().selectable(true));
                }
                "Limitations" => muted(ui, value),
                _ => {}
            }
        }
        if !row.facts.iter().any(|(k, _)| k == "Limitations") {
            muted(ui, &s.page.note);
        }
        originals(ui, &s.page, 0, &s.build);
        if evidence {
            self.show_evidence(location.to_owned(), EvidenceMode::Function);
        }
    }
}
