//! A compact, keyboard-selectable table with a bounded inspector.
use super::*;
use egui::{Align2, FontId, Pos2, Rect, Sense, Stroke, StrokeKind};

struct Column(&'static str, u8, bool);
fn columns(q: &Request, observations: bool) -> &'static [Column] {
    match q.view {
        View::Overview => &[
            Column("Source", 58, false),
            Column("Kind", 17, false),
            Column("Status", 25, false),
        ],
        View::Jobs => &[
            Column("Checkpoint", 52, false),
            Column("State", 26, false),
            Column("Upstream", 22, true),
        ],
        View::Search => &[
            Column("Name", 33, false),
            Column("RVA", 20, true),
            Column("Module", 23, false),
            Column("Certainty", 24, false),
        ],
        View::Investigate if !observations => &[
            Column("Location", 26, false),
            Column("Leaf", 15, true),
            Column("Stack", 15, true),
            Column("Sessions", 22, true),
            Column("Windows", 22, true),
        ],
        View::Investigate => &[
            Column("Location", 26, false),
            Column("Leaf", 17, true),
            Column("Stack", 17, true),
            Column("Sessions", 22, true),
            Column("Typed", 18, true),
        ],
        View::Evidence if !opaque(q) => {
            &[Column("Evidence key", 77, false), Column("Facts", 23, true)]
        }
        View::Evidence => &[
            Column("Role", 26, false),
            Column("Relationship or message", 40, false),
            Column("Source", 34, false),
        ],
        View::Compare => &[
            Column("Baseline", 35, false),
            Column("Current", 35, false),
            Column("Change", 30, false),
        ],
        View::Package => &[
            Column("Feature", 34, false),
            Column("Key", 40, false),
            Column("Status", 26, false),
        ],
        View::Doctor => &[Column("Check", 65, false), Column("Status", 35, false)],
        _ => &[Column("Item", 65, false), Column("Decision", 35, false)],
    }
}
impl Column {
    fn value<'a>(&self, index: usize, row: &'a GridRow) -> &'a str {
        row.cells
            .get(if self.0 == "Windows" { 5 } else { index })
            .map_or("—", String::as_str)
    }
}
fn visible_name(text: &str, budget: usize) -> String {
    if text.chars().count() > budget {
        if let Some((_, leaf)) = text.rsplit_once("::") {
            if !leaf.is_empty() {
                return leaf.to_owned();
            }
        }
    }
    text.to_owned()
}
fn role_title(role: &str) -> String {
    let mut title = role.to_owned();
    if let Some(first) = title.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    title
}

fn draw_cells(ui: &Ui, r: Rect, cols: &[Column], row: Option<&GridRow>, selected: bool) {
    let painter = ui.painter_at(r);
    let mut left = r.left();
    for (i, Column(name, percent, right)) in cols.iter().enumerate() {
        let width = r.width() * f32::from(*percent) / 100.;
        let text = match row {
            None => *name,
            Some(v) => cols[i].value(i, v),
        };
        let chip = row.is_some()
            && matches!(
                *name,
                "Certainty" | "Status" | "State" | "Role" | "Decision"
            );
        let warn = matches!(
            text,
            "Uncertain start"
                | "Conflicting"
                | "Held"
                | "Failed"
                | "Skipped"
                | "fail"
                | "warn"
                | "FAIL"
                | "WARN"
                | "Withheld"
                | "Hold"
                | "Review"
        );
        let color = if chip && warn {
            WARNING
        } else if selected && i == 0 {
            ACCENT
        } else if row.is_none() {
            Color32::from_rgb(60, 80, 104)
        } else {
            INK
        };
        let font = if row.is_none() || chip {
            semibold(ui, 13.)
        } else if selected && i == 0 {
            semibold(ui, 14.)
        } else if *right && row.is_some() {
            FontId::monospace(13.)
        } else {
            FontId::proportional(if row.is_none() { 13. } else { 14. })
        };
        let mut content = if *name == "Role" {
            role_title(text)
        } else {
            text.to_owned()
        };
        if i == 0 && row.is_some() && !chip {
            let budget = ((width - 18.) / 8.0).max(7.) as usize;
            if *name == "Name" {
                content = visible_name(text, budget);
            } else if text.chars().count() > budget {
                let front = budget / 3;
                let tail = text.chars().count().saturating_sub(budget - front - 2);
                content = format!(
                    "{}…{}",
                    text.chars().take(front).collect::<String>(),
                    text.chars().skip(tail).collect::<String>()
                );
            }
        }
        let mut job = egui::text::LayoutJob::simple_singleline(content, font, color);
        job.wrap.max_rows = 1;
        job.wrap.max_width = (width - if chip { 26. } else { 14. }).max(10.);
        let galley = painter.layout_job(job);
        let (x, anchor) = if *right {
            (left + width - 7., Align2::RIGHT_CENTER)
        } else {
            (left + 8., Align2::LEFT_CENTER)
        };
        let pos = anchor
            .anchor_size(Pos2::new(x, r.center().y), galley.size())
            .min;
        let pos = if chip { pos + egui::vec2(5., 0.) } else { pos };
        if chip {
            painter.rect_filled(
                Rect::from_min_size(pos, galley.size()).expand2(egui::vec2(5., 3.)),
                5.,
                if warn {
                    Color32::from_rgb(255, 239, 217)
                } else {
                    Color32::from_rgb(226, 235, 245)
                },
            );
        }
        painter.galley(pos, galley, color);
        left += width;
    }
}
fn grid(
    ui: &mut Ui,
    cols: &[Column],
    rows: &[GridRow],
    selected: &mut usize,
    height: f32,
    reveal: bool,
) -> bool {
    let mut activate = false;
    Frame::new()
        .stroke(Stroke::new(1_f32, LINE))
        .corner_radius(6.)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            let (header, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 30.), Sense::hover());
            ui.painter()
                .rect_filled(header, 4., Color32::from_rgb(232, 239, 247));
            draw_cells(ui, header, cols, None, false);
            let mut area = egui::ScrollArea::vertical();
            if reveal {
                // Only move the inner results viewport, leaving keyboard focus and the outer page intact.
                let top = (*selected as f32 * 33. + 16.5 - height / 2.).max(0.);
                area = area.vertical_scroll_offset(top);
            }
            area.id_salt("result-lines")
                .min_scrolled_height(height.min(rows.len() as f32 * 33.))
                .auto_shrink([false, true])
                .max_height(height)
                .show(ui, |ui| {
                    for (index, row) in rows.iter().enumerate() {
                        let (_, r) = ui.allocate_space(egui::vec2(ui.available_width(), 33.));
                        let id = ui.make_persistent_id(("result-row", index));
                        let response = ui.interact(r, id, Sense::click());
                        let label = cols
                            .iter()
                            .enumerate()
                            .map(|(i, col)| format!("{}  {}", col.0, col.value(i, row)))
                            .collect::<Vec<_>>()
                            .join("   ·   ");
                        if response.clicked() {
                            *selected = index;
                            response.request_focus();
                            let previous = ui.data_mut(|d| {
                                let last = d.get_temp::<usize>(ui.id());
                                d.insert_temp(ui.id(), index);
                                last
                            });
                            activate = (response.double_clicked() && previous == Some(index))
                                || ui.input(|i| i.key_pressed(Key::Enter));
                        }
                        if response.has_focus() && ui.is_enabled() {
                            ui.memory_mut(|m| {
                                m.set_focus_lock_filter(
                                    id,
                                    egui::EventFilter {
                                        vertical_arrows: true,
                                        ..Default::default()
                                    },
                                )
                            });
                            let to = ui.input_mut(|i| {
                                if i.consume_key(egui::Modifiers::NONE, Key::ArrowDown) {
                                    Some((index + 1).min(rows.len() - 1))
                                } else if i.consume_key(egui::Modifiers::NONE, Key::ArrowUp) {
                                    Some(index.saturating_sub(1))
                                } else {
                                    None
                                }
                            });
                            if let Some(to) = to {
                                *selected = to;
                                let target = ui.make_persistent_id(("result-row", to));
                                ui.memory_mut(|m| m.request_focus(target));
                                // egui applies the arrow lock only after a pass with stable focus.
                                ui.ctx().request_discard("Apply row keyboard focus");
                                ui.scroll_to_rect(
                                    r.translate(egui::vec2(
                                        0.,
                                        (to as f32 - index as f32) * r.height(),
                                    )),
                                    None,
                                );
                            }
                        }
                        if response.gained_focus() {
                            response.scroll_to_me(None);
                        }
                        let active = *selected == index;
                        response.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::WidgetType::SelectableLabel,
                                ui.is_enabled(),
                                active,
                                &label,
                            )
                        });
                        let bg = if active {
                            TINT
                        } else if response.hovered() {
                            Color32::from_rgb(237, 244, 249)
                        } else if index % 2 == 0 {
                            Color32::WHITE
                        } else {
                            Color32::from_rgb(248, 250, 253)
                        };
                        ui.painter().rect_filled(r, 0., bg);
                        ui.painter()
                            .hline(r.x_range(), r.top(), Stroke::new(0.65_f32, LINE));
                        if active {
                            ui.painter().rect_filled(
                                Rect::from_min_size(r.min, egui::vec2(3., r.height())),
                                0.,
                                TEAL,
                            );
                        }
                        if response.has_focus() {
                            ui.painter().rect_stroke(
                                r.shrink(1.),
                                3.,
                                Stroke::new(1.5_f32, ACCENT),
                                StrokeKind::Inside,
                            );
                        }
                        draw_cells(ui, r, cols, Some(row), active);
                        response
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(data::clipped(&label));
                    }
                });
        });
    activate
}

enum Action {
    Find(String),
    Evidence(String, EvidenceMode),
}
fn main_location<'a>(q: &Request, s: &Snapshot, key: &'a str) -> Option<&'a str> {
    let rva = match q.view {
        View::Search | View::Evidence if !opaque(q) => {
            let (build, rva) = key.split_once('+')?;
            if build != s.build {
                return None;
            }
            rva
        }
        View::Investigate => key,
        _ => return None,
    };
    project::location(rva).filter(|v| *v == rva)
}
fn inspect(ui: &mut Ui, s: &Snapshot, q: &Request, index: usize, height: f32) -> Option<Action> {
    let mut action = None;
    let page = &s.page;
    let row = page.grid.get(index)?;
    let full = |field: &str| {
        row.facts
            .iter()
            .find(|(k, _)| k == field)
            .map(|(_, v)| v.as_str())
    };
    let key = row
        .key
        .as_deref()
        .or_else(|| row.cells.first().map(String::as_str))
        .unwrap_or_default();
    let key = if q.view == View::Jobs {
        full("Checkpoint").unwrap_or(key)
    } else {
        key
    };
    Frame::new()
        .fill(Color32::from_rgb(246, 249, 252))
        .corner_radius(7.)
        .stroke(Stroke::new(1_f32, LINE))
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let first = row.cells.first().map_or("Selected result", String::as_str);
            let first = if q.view == View::Search {
                full("Name or alias").unwrap_or(first)
            } else {
                first
            };
            let title = match q.view {
                View::Investigate => format!("Location {first}"),
                View::Evidence if opaque(q) => format!("{} fact", role_title(first)),
                View::Jobs if first.chars().count() > 32 => format!(
                    "{} checkpoint",
                    row.cells.get(1).map_or("Saved", String::as_str)
                ),
                View::Compare => format!(
                    "{} to {}",
                    first,
                    row.cells.get(1).map_or("Unknown", String::as_str)
                ),
                _ => first.to_owned(),
            };
            let long = title.chars().count() > 80;
            let heading = if long {
                format!(
                    "{}…{}",
                    title.chars().take(18).collect::<String>(),
                    title
                        .chars()
                        .skip(title.chars().count() - 18)
                        .collect::<String>()
                )
            } else {
                title.clone()
            };
            ui.add(
                egui::Label::new(RichText::new(heading).font(semibold(ui, 17.)).color(ACCENT))
                    .wrap()
                    .selectable(true),
            )
            .on_hover_text(&title);
            if long {
                ui.collapsing("Full name", |ui| {
                    ui.add(egui::Label::new(&title).wrap().selectable(true));
                });
            }
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.;
                ui.spacing_mut().button_padding.x = 8.;
                if let Some(rva) = row.key.as_deref().and_then(|id| main_location(q, s, id)) {
                    if q.view == View::Investigate
                        && q.input.is_empty()
                        && ui.button(format!("Open {rva}")).clicked()
                    {
                        action = Some(Action::Find(rva.into()));
                    }
                    if s.observations
                        && (q.view != View::Investigate || ui.available_width() > 230.)
                        && ui
                            .button(if q.view == View::Evidence {
                                "Look up function"
                            } else {
                                "View evidence"
                            })
                            .clicked()
                    {
                        action = Some(Action::Evidence(rva.into(), EvidenceMode::Function));
                    }
                }
                if q.view == View::Evidence && !opaque(q) {
                    let Some(key) = row.key.as_deref() else {
                        return;
                    };
                    if ui.button("Explain key").clicked() {
                        action = Some(Action::Evidence(key.into(), EvidenceMode::Key));
                    }
                }
                let copy = match q.view {
                    View::Investigate => "Copy location",
                    View::Evidence if !opaque(q) => "Copy key",
                    View::Overview => "Copy path",
                    View::Search => "Copy location ID",
                    View::Evidence => "Copy fact ID",
                    View::Jobs => "Copy job ID",
                    View::Compare => "Copy baseline",
                    View::Package => "Copy key",
                    View::Behavior => "Copy decision",
                    View::Doctor => "Copy check ID",
                    _ => "Copy value",
                };
                detail::copy(ui, copy, key);
                if q.view == View::Search {
                    detail::copy(ui, "Copy name", first);
                }
            });
            egui::ScrollArea::vertical()
                .id_salt(("inspect", index))
                .max_height(height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.;
                    ui.spacing_mut().interact_size.y = 20.;
                    for (label, value) in &row.facts {
                        if (opaque(q) && label == "Role" && value == first)
                            || value == &title
                            || matches!(
                                label.as_str(),
                                "Location" | "SHA-256" | "Record ID" | "Checkpoint"
                            )
                        {
                            continue;
                        }
                        let value = if opaque(q) && matches!(label.as_str(), "Subject" | "Object") {
                            detail::location(value, &s.build).unwrap_or(value)
                        } else {
                            value.as_str()
                        };
                        if label == "Next check" {
                            detail::next_check(ui, value);
                            ui.add_space(4.);
                        } else if value.chars().count() < 40 {
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(124., 20.),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_min_width(124.);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(label).size(13.).color(DIM),
                                            )
                                            .wrap(),
                                        );
                                    },
                                );
                                ui.add(egui::Label::new(value).wrap().selectable(true));
                            });
                        } else {
                            eyebrow(ui, label);
                            ui.add(egui::Label::new(value).wrap().selectable(true));
                        }
                    }
                    if row.facts.is_empty() {
                        for (i, column) in columns(q, s.observations).iter().enumerate() {
                            let value = column.value(i, row);
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(column.0);
                                ui.label(value);
                            });
                        }
                    }
                    detail::originals(ui, page, index, &s.build);
                });
        });
    action
}
impl Desktop {
    pub(super) fn table(&mut self, ui: &mut Ui) {
        let Some(s) = self.snapshot.as_ref() else {
            return;
        };
        let q = &self.request;
        let rows = &s.page.grid;
        #[cfg(windows)]
        if q.view == View::Evidence
            && q.evidence_mode == EvidenceMode::Key
            && rows
                .iter()
                .any(|row| row.facts.iter().any(|(label, _)| label == "Message"))
        {
            crate::ui::style::localized_fonts(ui.ctx());
        }
        if rows.is_empty() {
            for (label, detail) in &s.page.rows {
                ui.collapsing(label, |ui| {
                    ui.add(egui::Label::new(detail).wrap().selectable(true));
                });
            }
            return;
        }
        let cols = columns(q, s.observations);
        let reveal = std::mem::take(&mut self.browse.active.reveal);
        let selected = &mut self.browse.active.selected;
        *selected = (*selected).min(rows.len() - 1);
        let height = (ui.ctx().screen_rect().height() - 365.).clamp(132., 410.);
        let mut activate = false;
        let mut action = None;
        ui.add_space(4.);
        ui.push_id(
            (
                &q.root,
                &q.revision,
                q.view as u8,
                q.evidence_mode as u8,
                q.contains,
                q.queue_filter,
                q.queue_sort,
                q.offset,
                q.limit,
                &q.input,
                &q.filter,
                &q.version,
            ),
            |ui| {
                if ui.available_width() >= 770. {
                    let width = (ui.available_width() * 0.61).max(460.);
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(
                            egui::vec2(width, 32. + height.min(rows.len() as f32 * 33.)),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                activate = grid(ui, cols, rows, selected, height, reveal);
                            },
                        );
                        ui.vertical(|ui| action = inspect(ui, s, q, *selected, height - 24.));
                    });
                } else {
                    activate = grid(ui, cols, rows, selected, height.min(231.), reveal);
                    action = inspect(ui, s, q, *selected, 178.);
                }
            },
        );
        if activate && q.view == View::Investigate && q.input.is_empty() {
            if let Some(key) = rows[*selected]
                .key
                .as_deref()
                .and_then(|key| main_location(q, s, key))
            {
                action = Some(Action::Find(key.into()));
            }
        }
        if activate && q.view == View::Evidence && !opaque(q) {
            if let Some(key) = &rows[*selected].key {
                action = Some(Action::Evidence(key.clone(), EvidenceMode::Key));
            }
        }
        match action {
            Some(Action::Find(key)) => {
                self.draft = key;
                self.submit_query();
            }
            Some(Action::Evidence(key, mode)) => self.show_evidence(key, mode),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qualified_names_prioritize_the_distinguishing_operation() {
        for verb in ["Add", "Drop"] {
            let leaf = format!("Inventory.{verb}ForSelectedItem");
            let full = format!("Ledger::Inventory::Presentation::{leaf}");
            assert_eq!(visible_name(&full, 22), leaf);
            assert_eq!(visible_name(&full, 80), full);
        }
    }
    #[test]
    fn evidence_titles_and_locations_preserve_other_identifiers() {
        assert_eq!(role_title("incoming route"), "Incoming route");
        assert_eq!(role_title("Supporting"), "Supporting");
        let build = "a".repeat(64);
        assert_eq!(
            detail::location(&format!("{build}+0x1A"), &build),
            Some("0x1A")
        );
        for key in [
            format!("{}+0x1A", "b".repeat(64)),
            format!("{build}+0x1A tail"),
            format!("{build}+0x100000000"),
            "0x0001".into(),
        ] {
            assert_eq!(detail::location(&key, &build), None);
        }
    }
    #[test]
    fn evidence_links_only_use_the_main_module() {
        let mut request = Request::open("demo".into());
        request.view = View::Search;
        let mut s = crate::demo::overview();
        s.build = "a".repeat(64);
        assert_eq!(
            main_location(&request, &s, &format!("{}+0x1040", s.build)),
            Some("0x1040")
        );
        for key in [
            format!("{}+0x1040", "b".repeat(64)),
            "0x1040".into(),
            format!("{}+0x1040   ·   text", s.build),
        ] {
            assert_eq!(main_location(&request, &s, &key), None);
        }
    }
}
