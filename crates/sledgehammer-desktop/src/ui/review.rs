//! Explicit, local file reviews. Editing a draft never runs a query.
use super::*;

fn path_field(ui: &mut Ui, label: &str, value: &mut String, folder: bool) -> bool {
    path_row(
        ui,
        label,
        value,
        folder,
        if folder {
            "Paste a folder path"
        } else {
            "Paste a file path"
        },
    )
}

pub(super) fn path_row(
    ui: &mut Ui,
    label: &str,
    value: &mut String,
    folder: bool,
    hint: &str,
) -> bool {
    path_input(ui, label, value, folder, hint, 4096)
}

pub(crate) fn path_input(
    ui: &mut Ui,
    label: &str,
    value: &mut String,
    folder: bool,
    hint: &str,
    limit: usize,
) -> bool {
    ui.push_id(label, |ui| {
        let caption = ui.label(RichText::new(label).font(semibold(ui, 15.)));
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
            let reserve = if cfg!(windows) {
                let label = ui.painter().layout_no_wrap(
                    "Browse…".into(),
                    egui::TextStyle::Button.resolve(ui.style()),
                    ui.visuals().text_color(),
                );
                (label.size().x + 2. * ui.spacing().button_padding.x)
                    .max(ui.spacing().interact_size.x)
                    + ui.spacing().item_spacing.x
            } else {
                0.
            };
            let width = (ui.available_width() - reserve).max(100.);
            let response = ui
                .allocate_ui(egui::vec2(width, CONTROL_HEIGHT), |ui| {
                    ui.add(
                        project_input(value)
                            .desired_width(f32::INFINITY)
                            .char_limit(limit)
                            .hint_text(hint),
                    )
                    .labelled_by(caption.id)
                })
                .inner;
            if !value.is_empty() {
                response.clone().on_hover_text(value.as_str());
            }
            if cfg!(windows) {
                // Keep the text field first in tab order and anchor Browse at the card edge.
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), CONTROL_HEIGHT),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| crate::runner::browse(ui, value, folder),
                );
            }
            response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
        })
        .inner
    })
    .inner
}

fn package_fields(ui: &mut Ui, o: &mut crate::imports::Options) -> Option<&'static str> {
    path_field(ui, "Requirements JSON file", &mut o.requirements, false);
    ui.collapsing("Filter and related files", |ui| {
        let filter = ui.label("Filter by feature, key or ID");
        ui.add(project_input(&mut o.filter).desired_width(f32::INFINITY))
            .labelled_by(filter.id);
        path_field(ui, "Parent package folder", &mut o.parent, true);
        path_field(ui, "Framework preview JSON", &mut o.framework, false);
        muted(
            ui,
            "A parent lets you compare values. Framework declarations are advisory.",
        );
    });
    ui.collapsing("Publisher verification", |ui| {
        let label = ui.label("Trusted publisher public key (64 hex characters)");
        ui.add(project_input(&mut o.key).desired_width(f32::INFINITY))
            .labelled_by(label.id);
        path_field(ui, "Detached signature file", &mut o.signature, false);
        let floor = ui.label("Minimum release (optional)");
        ui.add(project_input(&mut o.floor)).labelled_by(floor.id);
    });
    if o.key.is_empty() && o.signature.is_empty() && o.floor.is_empty() {
        muted(
            ui,
            "Unsigned preview. Add a trusted public key and signature to verify the publisher.",
        );
    } else if o.signature.trim().is_empty()
        || o.key.trim().len() != 64
        || !o.key.trim().bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some("In Publisher verification, enter a 64-character hex public key and select a signature file.");
    } else if !o.floor.is_empty() && o.floor.trim().parse::<u32>().is_err() {
        return Some("In Publisher verification, enter a whole number for minimum release.");
    } else {
        muted(
            ui,
            "The package must pass publisher verification before results appear.",
        );
    }
    None
}

impl Desktop {
    pub(super) fn import_form(&mut self, ui: &mut Ui) -> bool {
        let view = self.request.view;
        let (purpose, label, action, folder) = match view {
            View::Compare => (
                "Compare functions and fields with an earlier build of this project.",
                "Earlier project folder", "Compare builds", true,
            ),
            View::Package => (
                "Check supported features using a package containing manifest.json and table.shrt.",
                "Address package folder", "Check package", true,
            ),
            View::Doctor => (
                "Read a saved doctor v1 report. Paths and logs are private. No repairs run and the project match is unverified.",
                "Diagnostics JSON file", "Read diagnostics", false,
            ),
            View::Behavior => (
                "Review retained and held items in a behavior benchmark exported for this build.",
                "Behavior review JSON file", "Open review", false,
            ),
            _ => return false,
        };
        muted(ui, purpose);
        let enter = path_field(ui, label, &mut self.draft, folder);
        let missing = if view == View::Package {
            package_fields(ui, &mut self.options)
        } else {
            None
        };
        if let Some(message) = missing {
            ui.colored_label(WARNING, message);
        }
        let needs_requirements =
            view == View::Package && self.options.requirements.trim().is_empty();
        let ready = !self.draft.trim().is_empty() && !needs_requirements && missing.is_none();
        let changed = self.request.input != self.draft || self.request.options != self.options;
        let enabled = ready && (!self.pending || changed);
        let clicked = ui
            .horizontal_wrapped(|ui| {
                let clicked = ui
                    .add_enabled_ui(enabled, |ui| primary(ui, action).clicked())
                    .inner;
                if missing.is_none() && changed && !self.request.input.is_empty() {
                    muted(ui, "Inputs changed. Run again to refresh the results.");
                } else if needs_requirements && !self.draft.trim().is_empty() {
                    muted(ui, "Choose the requirements JSON file.");
                } else if self.draft.trim().is_empty() {
                    muted(
                        ui,
                        if folder {
                            "Choose a folder to continue."
                        } else {
                            "Choose a file to continue."
                        },
                    );
                }
                clicked
            })
            .inner;
        if enabled && (clicked || enter) {
            self.request.input.clone_from(&self.draft);
            self.request.options.clone_from(&self.options);
            self.request.version = None;
            self.request.offset = 0;
            self.request.cursor = None;
            self.request.baseline_revision = None;
            self.request.limit = data::LIMIT;
            self.history.clear();
            self.fetch();
            return true;
        }
        ready && !changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edited_reviews_hide_results_until_submission() {
        let ctx = Context::default();
        let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
        let visible = |app: &mut Desktop| {
            let mut result = false;
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    result = app.import_form(ui);
                });
            });
            result
        };
        for view in [View::Compare, View::Doctor, View::Behavior, View::Package] {
            app.request.view = view;
            app.request.input = "first".into();
            app.draft = "first".into();
            app.options.requirements = "requirements.json".into();
            app.request.options.clone_from(&app.options);
            assert!(visible(&mut app));
            app.draft = "edited".into();
            assert!(!visible(&mut app));
            assert!(!app.pending);
        }
        app.draft = "first".into();
        app.options.filter = "changed".into();
        assert!(!visible(&mut app));
        app.options.key = "unpaired".into();
        app.request.options.clone_from(&app.options);
        assert!(!visible(&mut app));
    }

    #[test]
    fn package_form_fields_and_actions_align_at_both_widths() {
        use egui::accesskit::Role;
        for (width, height, scale) in [(840., 540., 2.), (1360., 860., 1.)] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.request.view = View::Package;
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, height),
                )),
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(scale);
            let mut right = 0.;
            let output = ctx.run(input, |ctx| {
                egui::SidePanel::left("rail")
                    .exact_width(225.)
                    .show(ctx, |_| {});
                egui::CentralPanel::default()
                    .frame(Frame::new().inner_margin(16))
                    .show(ctx, |ui| {
                        card().show(ui, |ui| {
                            project_style(ui);
                            right = ui.max_rect().right();
                            assert!(!app.import_form(ui));
                        });
                    });
            });
            let tree = output.platform_output.accesskit_update.unwrap();
            let bounds = |role: Role, label: Option<&str>| {
                tree.nodes
                    .iter()
                    .map(|(_, n)| n)
                    .filter(|n| n.role() == role && label.is_none_or(|l| n.label() == Some(l)))
                    .map(|n| n.bounds().unwrap())
                    .collect::<Vec<_>>()
            };
            let fields = bounds(Role::TextInput, None);
            assert_eq!(fields.len(), 2);
            let browse = bounds(Role::Button, Some("Browse…"));
            if cfg!(windows) {
                assert_eq!(browse.len(), 2);
            }
            for group in [
                &fields,
                &browse,
                &bounds(Role::Button, Some("Check package")),
            ] {
                for r in group {
                    assert!(
                        (r.x1 - group[0].x1).abs() < 1. && r.x1 <= f64::from(right) + 1.,
                        "{r:?} vs {right}"
                    );
                    assert!(
                        (r.y1 - r.y0 - f64::from(CONTROL_HEIGHT)).abs() <= 1.,
                        "{r:?}"
                    );
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
#[test]
fn path_controls_align_with_card_at_both_scales() {
    use egui::accesskit::Role;
    for (width, scale) in [(840., 2.), (1120., 1.)] {
        let ctx = Context::default();
        ctx.enable_accesskit();
        style(&ctx);
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 540.),
            )),
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(scale);
        let mut right = 0.;
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                project_style(ui);
                right = ui.available_rect_before_wrap().right();
                path_field(ui, "Requirements JSON file", &mut String::new(), false);
                path_field(ui, "Folder", &mut String::new(), true);
            });
        });
        let tree = output.platform_output.accesskit_update.unwrap();
        let controls = |role| {
            tree.nodes
                .iter()
                .filter(move |(_, n)| n.role() == role)
                .map(|(_, n)| n.bounds().unwrap())
                .collect::<Vec<_>>()
        };
        let fields = controls(Role::TextInput);
        let buttons = controls(Role::Button);
        assert_eq!((fields.len(), buttons.len()), (2, 2));
        for (field, button) in fields.iter().zip(buttons) {
            assert!(
                (button.x1 - right as f64).abs() * scale as f64 <= 1.,
                "{button:?} {right}"
            );
            assert!(
                (field.y0 - button.y0).abs() <= 0.5 && (field.y1 - button.y1).abs() <= 0.5,
                "{field:?} {button:?}"
            );
            assert!(field.x1 < button.x0);
        }
    }
}
