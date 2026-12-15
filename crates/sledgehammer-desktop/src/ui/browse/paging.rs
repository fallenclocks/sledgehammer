use super::controls::enter;
use super::*;
impl Desktop {
    pub(super) fn queue_controls(&mut self, ui: &mut Ui) {
        use data::{QueueFilter as Filter, QueueSort as Sort};
        let q = &self.request;
        let mut filter = q.queue_filter;
        let mut sort = q.queue_sort;
        let filters = [
            (Filter::All, "All locations"),
            (Filter::MultipleSessions, "Multiple sessions"),
            (Filter::RepeatedWindows, "Repeated windows"),
            (Filter::WithObservations, "With observations"),
            (Filter::WithoutObservations, "Without observations"),
        ];
        let sorts = [
            (Sort::Recommended, "Recommended"),
            (Sort::Leaf, "Most leaf hits"),
            (Sort::Windows, "Most windows"),
            (Sort::Stack, "Most stack hits"),
            (Sort::Sessions, "Most sessions"),
            (Sort::Typed, "Most typed facts"),
            (Sort::Address, "Lowest address"),
        ];
        ui.add_enabled_ui(!self.pending, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.;
                ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
                let label = ui.label("Show");
                let combo = egui::ComboBox::from_id_salt("queue-filter")
                    .width(180.)
                    .selected_text(filters.iter().find(|(kind, _)| *kind == filter).unwrap().1)
                    .show_ui(ui, |ui| {
                        for (kind, title) in filters {
                            ui.selectable_value(&mut filter, kind, title);
                        }
                    })
                    .response
                    .labelled_by(label.id);
                ui.ctx().accesskit_node_builder(combo.id, |node| {
                    node.set_value(
                        filters
                            .iter()
                            .find(|(v, _)| *v == filter)
                            .unwrap()
                            .1
                            .to_string(),
                    )
                });
                let label = ui.label("Sort");
                let combo = egui::ComboBox::from_id_salt("queue-sort")
                    .width(148.)
                    .selected_text(sorts.iter().find(|(kind, _)| *kind == sort).unwrap().1)
                    .show_ui(ui, |ui| {
                        for (kind, title) in sorts {
                            ui.selectable_value(&mut sort, kind, title);
                        }
                    })
                    .response
                    .labelled_by(label.id);
                ui.ctx().accesskit_node_builder(combo.id, |node| {
                    node.set_value(
                        sorts
                            .iter()
                            .find(|(v, _)| *v == sort)
                            .unwrap()
                            .1
                            .to_string(),
                    )
                });
                if q.custom_queue()
                    && ui
                        .button("Reset")
                        .on_hover_text("Show all locations in recommended order")
                        .clicked()
                {
                    filter = Filter::All;
                    sort = Sort::Recommended;
                }
            })
        });
        if filter != q.queue_filter || sort != q.queue_sort {
            self.apply_queue(filter, sort);
        }
    }
    pub(in crate::ui) fn apply_queue(&mut self, filter: data::QueueFilter, sort: data::QueueSort) {
        let mut q = self.fresh();
        q.input.clear();
        q.queue_filter = filter;
        q.queue_sort = sort;
        self.read_page(q);
    }
    pub(super) fn go(&mut self, page: usize, limit: usize) {
        let mut q = self.request.clone();
        q.limit = limit;
        q.offset = (page - 1) * limit;
        if q.view == View::Investigate {
            q.input.clear();
            if q.custom_queue() {
                q.cursor = None;
            } else if let Some(s) = &self.snapshot {
                match data::investigation_cursor_for(s, page, limit) {
                    Ok(c) => q.cursor = c,
                    Err(e) if page != 1 => {
                        self.error = Some(e);
                        return;
                    }
                    Err(_) => q.cursor = None,
                }
            }
        }
        self.read_page(q);
    }
    pub(super) fn pager(&mut self, ui: &mut Ui) {
        let Some(s) = self.snapshot.as_ref() else {
            return;
        };
        let q = &self.request;
        let investigation = q.view == View::Investigate;
        if investigation && !q.input.is_empty() {
            return;
        }
        let total = if investigation && !q.custom_queue() {
            s.overview.locations
        } else {
            s.page.total
        };
        if total == 0 || (total <= data::LIMIT && s.page.next.is_none() && self.history.is_empty())
        {
            return;
        }
        let n = q.offset / q.limit + 1;
        let pages = total.div_ceil(q.limit);
        let mut target = None;
        let mut limit = q.limit;
        let first = count(q.offset + 1);
        let end = count((q.offset + limit).min(total));
        let range = format!(
            "{first}–{end} of {}{}",
            count(total),
            if investigation { " locations" } else { "" }
        );
        let text = if investigation {
            &mut self.investigation.page
        } else {
            &mut self.browse.active.page
        };
        if text.is_empty() && !ui.ctx().wants_keyboard_input() {
            *text = n.to_string();
        }
        let tight = ui.available_width() < 860.;
        let mut overview = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing.x = if tight { 5. } else { 8. };
            ui.label(RichText::new(&range).font(semibold(ui, 14.)).color(INK));
            if !import(q.view) && !opaque(q) {
                if !tight {
                    ui.add_space(5.);
                }
                let rows = ui.label(RichText::new("Rows").size(14.).color(DIM));
                let combo = egui::ComboBox::from_id_salt("page-size")
                    .width(58.)
                    .selected_text(limit.to_string())
                    .show_ui(ui, |ui| {
                        for value in [8, 12, 16] {
                            ui.selectable_value(&mut limit, value, value.to_string());
                        }
                    })
                    .response
                    .labelled_by(rows.id);
                ui.ctx()
                    .accesskit_node_builder(combo.id, |node| node.set_value(limit.to_string()));
            }
        };
        // Measure the navigation once, then emit widgets in reading order. Only the
        // final button is right-aligned, absorbing fractional font rounding.
        let gap = if tight { 4. } else { 5. };
        let padding = if tight { 6. } else { 8. };
        let min_button = if tight { 42. } else { 47. };
        const EDIT_WIDTH: f32 = 47.;
        const GO_WIDTH: f32 = 42.;
        let width = |label: &str, font: egui::FontId| {
            ui.painter()
                .layout_no_wrap(label.to_owned(), font, INK)
                .size()
                .x
                .ceil()
        };
        let step_width =
            |label: &str| (width(label, semibold(ui, 14.)) + 2. * padding).max(min_button);
        let steps = [
            ("First", 1),
            ("Previous", n.saturating_sub(1)),
            ("Next", n + 1),
            ("Last", pages),
        ];
        let current = format!("Page {}", count(n));
        let of = format!("of {}", count(pages));
        let navigation_width = if opaque(q) {
            step_width("Previous")
                + width(&current, egui::TextStyle::Body.resolve(ui.style()))
                + step_width("Next")
                + 2. * gap
        } else {
            let normal = egui::FontId::proportional(14.);
            let labels = width("Page", normal.clone()) + width(&of, normal);
            let edit = EDIT_WIDTH + 18.; // project_input horizontal margins
            steps
                .iter()
                .map(|(label, _)| step_width(label))
                .sum::<f32>()
                + 4.
                + labels
                + edit
                + GO_WIDTH
                + 7. * gap
        };
        let mut navigation = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.spacing_mut().button_padding.x = padding;
            ui.add_space((ui.available_width() - navigation_width).max(0.));
            let step = |ui: &mut Ui, label: &str, enabled: bool| {
                let button = egui::Button::new(RichText::new(label).font(semibold(ui, 14.)))
                    .min_size(egui::vec2(min_button, CONTROL_HEIGHT));
                ui.add_enabled(enabled, button).clicked()
            };
            let right = egui::Layout::right_to_left(egui::Align::Center);
            if opaque(q) {
                if step(ui, "Previous", !self.history.is_empty()) {
                    target = Some(n - 1);
                }
                ui.label(&current);
                if ui
                    .with_layout(right, |ui| step(ui, "Next", s.page.next.is_some()))
                    .inner
                {
                    target = Some(n + 1);
                }
            } else {
                for (label, to) in steps {
                    if step(ui, label, to != n && to > 0 && to <= pages) {
                        target = Some(to);
                    }
                }
                ui.add_space(4.);
                let label = ui.label(RichText::new("Page").size(14.).color(DIM));
                let edit = ui
                    .add(
                        project_input(text)
                            .char_limit(20)
                            .desired_width(EDIT_WIDTH)
                            .horizontal_align(egui::Align::Center),
                    )
                    .labelled_by(label.id);
                muted(ui, &of);
                let jump = ui
                    .with_layout(right, |ui| {
                        ui.add(
                            egui::Button::new("Go").min_size(egui::vec2(GO_WIDTH, CONTROL_HEIGHT)),
                        )
                        .clicked()
                    })
                    .inner;
                if jump || enter(ui, &edit) {
                    match text.trim().parse::<usize>() {
                        Ok(page) if (1..=pages).contains(&page) => target = Some(page),
                        _ => self.error = Some(format!("Enter a page from 1 to {}.", count(pages))),
                    }
                }
            }
        };
        Frame::new()
            .fill(Color32::from_rgb(244, 248, 251))
            .corner_radius(7.)
            .inner_margin(egui::Margin::symmetric(10, 5))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 4.;
                let mut compact = false;
                ui.horizontal(|ui| {
                    overview(ui);
                    if opaque(q) || pages > 1 {
                        compact = ui.available_width() < navigation_width;
                        if !compact {
                            navigation(ui);
                        }
                    }
                });
                if compact {
                    ui.horizontal(&mut navigation);
                }
            });
        if opaque(q) {
            if let Some(page) = target {
                let mut request = q.clone();
                request.offset = (page - 1) * q.limit;
                request.cursor = if page < n {
                    self.history.last().cloned().flatten()
                } else {
                    s.page.next.clone()
                };
                self.read_page(request);
            }
            return;
        }
        if limit != q.limit {
            target = Some((q.offset + self.browse.active.selected) / limit + 1);
        }
        if let Some(page) = target {
            self.go(page, limit);
        }
    }
}
