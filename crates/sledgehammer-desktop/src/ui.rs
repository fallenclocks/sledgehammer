mod activity;
mod ai_bar;
mod approvals;
mod art;
mod autopilot;
mod browse;
mod check;
mod goals;
mod home;
mod project;
mod reader;
mod review;
mod style;
use crate::{
    data::{self, Request, ResultReport, Snapshot, View},
    demo::Demo,
};
use eframe::egui::{self, Color32, Context, Frame, Key, Margin, RichText, Ui};
use home::card;
pub(crate) use home::primary;
use reader::{Reply, Work};
pub(crate) use review::path_input;
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, Sender},
};

pub const INK: Color32 = Color32::from_rgb(25, 40, 59);
const DIM: Color32 = Color32::from_rgb(79, 97, 118);
pub const LINE: Color32 = Color32::from_rgb(214, 223, 232);
pub const TEAL: Color32 = Color32::from_rgb(10, 126, 114);
pub const ACCENT: Color32 = Color32::from_rgb(0, 99, 89);
const TINT: Color32 = Color32::from_rgb(226, 243, 239);
const RAIL: Color32 = Color32::from_rgb(19, 34, 53);
const WARNING: Color32 = Color32::from_rgb(148, 62, 12);

const CONTROL_HEIGHT: f32 = 34.;

fn semibold(ui: &Ui, size: f32) -> egui::FontId {
    let mut font = egui::TextStyle::Heading.resolve(ui.style());
    font.size = size;
    font
}

pub(super) fn project_input(value: &mut String) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(value)
        .margin(Margin::symmetric(9, 4))
        .vertical_align(egui::Align::Center)
        .min_size(egui::vec2(0., CONTROL_HEIGHT))
}

pub fn muted(ui: &mut Ui, s: &str) {
    ui.label(RichText::new(s).size(14.).color(DIM));
}
pub fn eyebrow(ui: &mut Ui, s: &str) {
    ui.label(RichText::new(s).size(12.).strong().color(DIM));
}
pub fn banner(ui: &mut Ui, title: &str, body: &str) {
    Frame::new()
        .inner_margin(20)
        .corner_radius(9)
        .fill(TINT)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).strong().size(20.).color(ACCENT));
            ui.add_space(3.);
            ui.label(body);
        });
}

fn style(ctx: &Context) {
    let heading = style::fonts(ctx);
    ctx.set_theme(egui::Theme::Light);
    ctx.set_visuals(egui::Visuals::light());
    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(12., 8.);
        s.spacing.button_padding = egui::vec2(13., 8.);
        s.spacing.interact_size.y = 32.;
        s.visuals.override_text_color = Some(INK);
        s.visuals.widgets.noninteractive.fg_stroke.color = INK;

        s.text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::new(22., heading));
        s.visuals.panel_fill = Color32::WHITE;
        s.visuals.selection.bg_fill = TINT;
        s.visuals.selection.stroke = egui::Stroke::new(2_f32, ACCENT);
        let input_fill = Color32::from_rgb(238, 244, 250);
        s.visuals.text_edit_bg_color = Some(input_fill);
        s.visuals.widgets.inactive.bg_fill = input_fill;
        s.visuals.widgets.inactive.bg_stroke =
            egui::Stroke::new(1_f32, Color32::from_rgb(116, 136, 157));
        s.visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.5_f32, TEAL);
        s.visuals.widgets.active.bg_stroke = egui::Stroke::new(2_f32, ACCENT);
        s.visuals.widgets.active.bg_fill = TINT;
        s.visuals.widgets.active.fg_stroke = egui::Stroke::new(2_f32, ACCENT);
        s.visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1_f32, LINE);
        s.visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(236, 241, 241);
        s.visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(214, 235, 232);
        for (kind, size) in [
            (egui::TextStyle::Heading, 22.),
            (egui::TextStyle::Body, 16.),
            (egui::TextStyle::Button, 15.),
            (egui::TextStyle::Monospace, 14.),
        ] {
            if let Some(font) = s.text_styles.get_mut(&kind) {
                font.size = size;
            }
        }
    });
}

fn project_style(ui: &mut Ui) {
    let style = ui.style_mut();
    style.spacing.scroll.floating_width = 5.;
    style.spacing.scroll.dormant_handle_opacity = 0.72;
    style.spacing.button_padding = egui::vec2(13., 6.);
    style.spacing.interact_size.y = CONTROL_HEIGHT;
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(14., egui::TextStyle::Heading.resolve(style).family),
    );
    style.visuals.text_edit_bg_color = Some(Color32::from_rgb(247, 250, 253));
    let widgets = &mut style.visuals.widgets;
    widgets.inactive.weak_bg_fill = Color32::from_rgb(241, 245, 249);
    widgets.hovered.weak_bg_fill = Color32::from_rgb(225, 236, 246);
    widgets.active.weak_bg_fill = Color32::from_rgb(208, 226, 240);
    widgets.hovered.bg_stroke = egui::Stroke::new(1_f32, Color32::from_rgb(109, 139, 166));
    widgets.active.bg_stroke = egui::Stroke::new(1.5_f32, ACCENT);
    widgets.active.fg_stroke.color = INK;
    widgets.inactive.bg_stroke = egui::Stroke::new(1_f32, Color32::from_rgb(169, 185, 200));
    for widget in [
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
        &mut widgets.open,
        &mut widgets.noninteractive,
    ] {
        widget.corner_radius = egui::CornerRadius::same(6);
        widget.expansion = 0.;
    }
}

fn brand(ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(26., 26.), egui::Sense::hover());
        for (x, y, w) in [(6., 2., 19.), (3., 10., 17.), (5., 18., 19.)] {
            let points = [(x, y), (x + w, y), (x + w - 4., y + 6.), (x - 4., y + 6.)]
                .map(|(x, y)| rect.min + egui::vec2(x, y));
            ui.painter().add(egui::Shape::convex_polygon(
                points.to_vec(),
                MINT,
                egui::Stroke::NONE,
            ));
        }
        ui.label(
            RichText::new("Sledgehammer")
                .font(semibold(ui, 18.))
                .strong()
                .color(Color32::WHITE),
        );
    });
}

const MINT: Color32 = Color32::from_rgb(97, 222, 194);
const RAIL_MUTED: Color32 = Color32::from_rgb(157, 178, 200);
const CANVAS: Color32 = Color32::from_rgb(242, 246, 250);
fn section(ui: &mut Ui, label: &str) {
    ui.add_space(9.);
    ui.horizontal(|ui| {
        ui.add_space(7.);
        ui.label(
            RichText::new(label)
                .font(semibold(ui, 12.))
                .color(Color32::from_rgb(185, 202, 221)),
        );
        let (rule, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(0.), 1.),
            egui::Sense::hover(),
        );
        ui.painter()
            .rect_filled(rule, 0., Color32::from_rgb(54, 74, 96));
    });
}

fn check_profile(s: &Snapshot) -> Option<&crate::profiles::Profile> {
    s.profile.as_ref().filter(|p| p.installed && p.check)
}
fn nav(ui: &mut Ui, selected: bool, label: &str) -> bool {
    let color = if selected {
        MINT
    } else {
        Color32::from_rgb(226, 235, 245)
    };
    // Measure full action names, including framework names supplied by manifests.
    let width = ui.available_width();
    let text = ui.painter().layout(
        label.into(),
        if selected {
            semibold(ui, 14.)
        } else {
            egui::FontId::proportional(14.)
        },
        color,
        (width - 44.).max(1.),
    );
    let height = (text.size().y + 10.).max(31.);
    let (r, response) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            label,
        )
    });
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
    let painter = ui.painter();
    let active = response.hovered() || response.has_focus();
    if selected || active {
        painter.rect_filled(
            r,
            6.,
            if selected {
                Color32::from_rgb(29, 75, 84)
            } else {
                Color32::from_rgb(39, 59, 80)
            },
        );
    }
    if selected {
        painter.rect_filled(
            egui::Rect::from_min_size(
                r.left_top() + egui::vec2(0., 6.),
                egui::vec2(3., r.height() - 12.),
            ),
            2.,
            MINT,
        );
    }
    if response.has_focus() {
        painter.rect_stroke(
            r.shrink(1.),
            6.,
            egui::Stroke::new(1.5_f32, MINT),
            egui::StrokeKind::Inside,
        );
    }
    art::icon(
        ui,
        r.left_center() + egui::vec2(19., 0.),
        label,
        if active || selected { MINT } else { RAIL_MUTED },
    );
    painter.galley(
        r.left_center() + egui::vec2(37., -text.size().y / 2.),
        text,
        color,
    );
    if label == "Open…" {
        painter.text(
            r.right_center() - egui::vec2(10., 0.),
            egui::Align2::RIGHT_CENTER,
            "Ctrl+O",
            egui::FontId::proportional(12.),
            RAIL_MUTED,
        );
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

pub enum Launch {
    Home,
    Example(bool),
    Overview,
    Path(PathBuf),
    Preset(String),
}
pub struct Desktop {
    demo: Demo,
    patch: Option<crate::patch::Patch>,
    runner: crate::runner::Runner,
    local: bool,
    maintainer: bool,
    path: String,
    open_dialog: bool,
    focus_path: bool,
    request: Request,
    draft: String,
    options: crate::imports::Options,
    history: Vec<Option<String>>,
    investigation: project::Investigation,
    browse: browse::Workspace,
    generation: reader::Generation,
    serial: u64,
    pending: bool,
    error: Option<String>,
    snapshot: Option<Snapshot>,
    home: bool,
    synthetic: bool,
    cards: Option<Vec<Result<serde_json::Value, String>>>,
    choices: Option<(Vec<crate::runner::setup::Setup>, bool)>,
    open_error: Option<String>,
    reading_page: bool,
    send: reader::Queue,
    receive: Receiver<Reply>,
    screenshot: Option<PathBuf>,
    frames: usize,
    monitor: activity::Monitor,
    approvals: approvals::ApprovalInbox,
    autopilot: autopilot::Panel,
    guided: goals::GuidedState,
    advanced_inspector: bool,
}

impl Desktop {
    pub fn new(
        ctx: &Context,
        launch: Launch,
        maintainer: bool,
        screenshot: Option<PathBuf>,
        smoke: bool,
    ) -> Self {
        style(ctx);
        let generation = reader::Generation::default();
        let (send, receive) = reader::start(ctx, generation.clone());
        let synthetic = screenshot.is_some() || smoke || matches!(launch, Launch::Overview);
        let advanced_inspector = matches!(launch, Launch::Overview);
        let mut app = Self {
            demo: Demo::default(),
            patch: if !synthetic {
                crate::patch::adjacent().map(|root| crate::patch::Patch::new(ctx, root))
            } else {
                None
            },
            runner: Default::default(),
            local: false,
            home: true,
            synthetic,
            cards: None,
            choices: None,
            open_error: None,
            reading_page: false,
            maintainer,
            path: String::new(),
            open_dialog: false,
            focus_path: false,
            request: Request::open(PathBuf::new()),
            draft: String::new(),
            options: Default::default(),
            history: Vec::new(),
            investigation: Default::default(),
            browse: Default::default(),
            generation,
            serial: 0,
            pending: false,
            error: None,
            snapshot: None,
            send,
            receive,
            screenshot,
            frames: 0,
            monitor: activity::Monitor::new(ctx),
            approvals: approvals::ApprovalInbox::new(ctx),
            autopilot: autopilot::Panel::new(ctx),
            guided: goals::GuidedState::default(),
            advanced_inspector,
        };
        match launch {
            Launch::Home => app.show_home(),
            Launch::Overview => {
                app.local = true;
                app.home = false;
                app.request = Request::open("Ledger lab".into());
                app.snapshot = Some(crate::demo::overview());
            }
            Launch::Example(library) => {
                app.home = false;
                app.demo.library = library;
            }
            Launch::Path(path) => app.open(path),
            Launch::Preset(slug) => app.queue(Work::Preset(slug)),
        }
        app
    }
    fn patch_active(&self) -> bool {
        self.patch.as_ref().is_some_and(|p| p.visible)
    }
    fn hide_patch(&mut self) {
        if let Some(p) = &mut self.patch {
            p.visible = false;
        }
    }
    fn switch(&mut self, view: View) {
        let returning = !self.local
            || self.home
            || self.runner.visible
            || self.patch_active()
            || !self.advanced_inspector;
        self.hide_patch();
        self.runner.visible = false;
        self.home = false;
        self.local = true;
        self.advanced_inspector = true;
        if self.request.view != view || returning {
            self.change_tab(view);
        }
    }
    fn rail(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing.y = 2.;
        ui.spacing_mut().interact_size.y = 16.;
        brand(ui);
        section(ui, "WORKSPACE");
        let workspace = !self.patch_active() && !self.runner.visible;
        if nav(ui, self.home && workspace, "Home") {
            self.show_home();
        }
        if nav(ui, self.open_dialog, "Open…") {
            self.dialog();
        }
        if nav(ui, self.runner.visible, "Project setup") && !self.synthetic {
            self.cancel();
            self.hide_patch();
            self.runner.show(&self.request.root);
        }
        if self.request.root.as_os_str().is_empty()
            || (!self.local && !self.runner.visible)
            || self.patch_active()
        {
            self.examples(ui, workspace);
        }
        if !self.request.root.as_os_str().is_empty() {
            if !self.advanced_inspector {
                section(ui, "GUIDED FLOW");
                for (step, label) in goals::GuidedStep::ALL {
                    let selected = workspace && self.local && self.guided.step == step;
                    if nav(ui, selected, label) {
                        self.cancel();
                        self.hide_patch();
                        if step == goals::GuidedStep::PickGame {
                            if !self.synthetic {
                                self.runner.show(&self.request.root);
                            }
                        } else {
                            self.runner.visible = false;
                            self.home = false;
                            self.local = true;
                            self.guided.step = step;
                            if self.snapshot.is_none() {
                                self.open(self.request.root.join("project.json"));
                            }
                        }
                    }
                }
                section(ui, "INSPECTOR");
                if self.autopilot.visible && nav(ui, false, "Autopilot") {
                    if self.snapshot.is_none() {
                        self.open(self.request.root.clone());
                    } else {
                        self.switch(View::Autopilot);
                    }
                }
                if nav(ui, false, "Advanced Inspector") {
                    self.hide_patch();
                    self.runner.visible = false;
                    self.home = false;
                    self.local = true;
                    self.advanced_inspector = true;
                }
                return;
            }
            let profile = self.snapshot.as_ref().and_then(|s| s.profile.as_ref());
            let check = self.snapshot.as_ref().and_then(check_profile).is_some();
            let diagnostics = profile.is_none_or(|p| p.diagnostics);
            for (group, views) in [
                ("PROJECT", &[View::Overview, View::Autopilot][..]),
                (
                    "EXPLORE",
                    &[View::Search, View::Investigate, View::Evidence],
                ),
                ("REVIEW", &[View::Compare, View::Package, View::Behavior]),
                (
                    "TOOLS",
                    &[View::Jobs, View::Check, View::Doctor, View::Assistant],
                ),
            ] {
                section(ui, group);
                for &view in views {
                    if (view == View::Check && !check)
                        || (view == View::Doctor && !diagnostics)
                        || (view == View::Autopilot && !self.autopilot.visible)
                    {
                        continue;
                    }
                    let Some((_, title)) = View::ALL.iter().find(|(v, _)| *v == view) else {
                        continue;
                    };
                    if nav(
                        ui,
                        workspace && self.local && self.request.view == view,
                        &self.view_label(view, title),
                    ) {
                        if self.snapshot.is_none() {
                            self.open(self.request.root.join("project.json"));
                        } else {
                            self.switch(view);
                        }
                    }
                }
            }
        }
    }
    fn examples(&mut self, ui: &mut Ui, workspace: bool) {
        section(ui, "EXAMPLES");
        if self
            .patch
            .as_ref()
            .is_some_and(|p| nav(ui, p.visible, "Patch example"))
        {
            self.cancel();
            self.runner.visible = false;
            if let Some(p) = &mut self.patch {
                p.select("C");
            }
        }
        for (library, label) in [(false, "Ledger lab"), (true, "Library example")] {
            if nav(
                ui,
                workspace && !self.home && !self.local && self.demo.library == library,
                label,
            ) {
                self.cancel();
                self.hide_patch();
                self.runner.visible = false;
                self.local = false;
                self.home = false;
                self.demo.library = library;
            }
        }
    }
    fn footer(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing.y = 3.;
        ui.add_space((ui.available_height() - 57.).max(0.));
        let (rule, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.), egui::Sense::hover());
        ui.painter()
            .rect_filled(rule, 0., Color32::from_rgb(56, 77, 99));
        ui.add_space(6.);
        ui.label(
            RichText::new("Offline workspace")
                .size(14.)
                .strong()
                .color(MINT),
        );
        if self.snapshot.is_some() && !self.synthetic {
            ui.add_enabled_ui(!self.runner.busy() && !self.open_dialog, |ui| {
                self.monitor.indicator(ui)
            });
        } else {
            ui.label(RichText::new("No live session").size(12.).color(RAIL_MUTED));
        }
    }
    fn header(&mut self, ui: &mut Ui) {
        if self.runner.visible {
            ui.heading("Project setup");
            return;
        }
        let project = self.local && !self.patch_active();
        let title = if self.patch_active() {
            "Patch example"
        } else if self.local {
            self.snapshot
                .as_ref()
                .map(|s| s.exe.as_str())
                .filter(|n| !n.is_empty())
                .unwrap_or("Local project")
        } else if self.demo.library {
            "Library example"
        } else {
            "Ledger lab"
        };
        if project {
            let folder = (!self.synthetic)
                .then(|| self.request.root.file_name()?.to_str())
                .flatten()
                .filter(|name| !name.is_empty());
            let revision = self.snapshot.as_ref().and_then(|s| s.revision.get(..8));
            let scope = if self.synthetic {
                "Illustration"
            } else if self.snapshot.as_ref().is_some_and(|s| s.overview.scoped) {
                "EXE only"
            } else {
                "Local project"
            };
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.;
                let toggle_label = if self.advanced_inspector {
                    "Guided Mode"
                } else {
                    "Advanced Inspector"
                };
                let toggle_reserve = if self.advanced_inspector { 116. } else { 154. };
                let space = (ui.available_width()
                    - toggle_reserve
                    - if revision.is_some() { 226. } else { 125. })
                .max(96.);
                let (symbol, _) =
                    ui.allocate_exact_size(egui::vec2(19., 19.), egui::Sense::hover());
                art::icon(ui, symbol.center(), "Open…", DIM);
                if let Some(folder) = folder {
                    let width = ui
                        .painter()
                        .layout_no_wrap(folder.to_owned(), egui::FontId::proportional(15.), DIM)
                        .size()
                        .x
                        .ceil()
                        .min((space * 0.35).min(220.));
                    let folder_text = RichText::new(folder).size(15.).color(DIM);
                    ui.add_sized(
                        egui::vec2(width, 30.),
                        egui::Label::new(folder_text).truncate(),
                    )
                    .on_hover_text(self.request.root.display().to_string());
                    ui.label(RichText::new("/").size(16.).color(DIM));
                }
                let width = (ui.available_width()
                    - toggle_reserve
                    - if revision.is_some() { 210. } else { 112. })
                .max(64.);
                ui.allocate_ui(egui::vec2(width, 32.), |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(title).font(semibold(ui, 17.)).color(INK))
                            .truncate(),
                    )
                    .on_hover_text(data::clipped(title));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let toggle_btn = egui::Button::new(
                        RichText::new(toggle_label)
                            .font(semibold(ui, 12.))
                            .color(if self.advanced_inspector { ACCENT } else { INK }),
                    )
                    .corner_radius(6.)
                    .min_size(egui::vec2(0., 26.));
                    if ui.add(toggle_btn).clicked() {
                        self.advanced_inspector = !self.advanced_inspector;
                        if !self.advanced_inspector {
                            self.guided.return_goal = None;
                        }
                    }
                    Frame::new()
                        .inner_margin(Margin::symmetric(9, 4))
                        .corner_radius(6.)
                        .fill(Color32::from_rgb(226, 234, 243))
                        .show(ui, |ui| {
                            ui.label(RichText::new(scope).font(semibold(ui, 12.)).color(DIM));
                        });
                    if let Some(id) = revision {
                        ui.label(
                            RichText::new(format!("rev {id}"))
                                .monospace()
                                .size(12.)
                                .color(DIM),
                        );
                    }
                });
            });
            return;
        }
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 245.).max(125.);
            ui.allocate_ui(egui::vec2(width, 36.), |ui| {
                ui.add(egui::Label::new(RichText::new(title).size(26.).strong()).truncate())
                    .on_hover_text(title);
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.selectable_value(&mut self.maintainer, true, "Maintainer");
                ui.selectable_value(&mut self.maintainer, false, "Mod author");
            });
        });
    }
    fn view_label(&self, view: View, fallback: &str) -> String {
        if let Some(p) = self.snapshot.as_ref().and_then(|s| s.profile.as_ref()) {
            match view {
                View::Check => return format!("{} check", p.framework_name),
                View::Doctor => return format!("{} diagnostics", p.framework_name),
                _ => {}
            }
        }
        fallback.into()
    }
    fn project(&mut self, ui: &mut Ui) {
        if !self.advanced_inspector {
            ui.horizontal(|ui| {
                let width = (ui.available_width() - 126.).max(100.);
                ui.allocate_ui(egui::vec2(width, CONTROL_HEIGHT), |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new("Guided Workspace")
                                .font(semibold(ui, 23.))
                                .color(INK),
                        )
                        .truncate(),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Reload   F5").clicked() {
                        self.open(self.request.root.join("project.json"));
                    }
                });
            });
            if self.synthetic {
                eyebrow(ui, "ILLUSTRATION   /   SYNTHETIC PROJECT");
            }
            if !self.synthetic && self.autopilot_ask(ui) {
                self.switch(View::Autopilot);
                return;
            }
            let Some(snapshot) = self.snapshot.as_mut() else {
                muted(
                    ui,
                    "Reload this project to check for changes after the offline run.",
                );
                return;
            };
            let activity_status = (!self.synthetic).then(|| self.monitor.status());
            let action = self.guided.show(
                ui,
                &self.request.root,
                snapshot,
                &mut self.approvals,
                activity_status,
                self.synthetic,
            );
            if let Some(action) = action {
                match action {
                    goals::GuidedAction::OpenSetup => {
                        if !self.synthetic {
                            self.cancel();
                            self.hide_patch();
                            self.runner.show(&self.request.root);
                        }
                    }
                    goals::GuidedAction::InspectFunction { rva, from_goal } => {
                        self.guided.return_goal = Some(from_goal);
                        self.advanced_inspector = true;
                        self.show_evidence(rva, data::EvidenceMode::Function);
                    }
                    goals::GuidedAction::OpenAdvanced(view) => {
                        self.switch(view);
                    }
                    goals::GuidedAction::OpenActivity => {
                        if !self.synthetic && !self.runner.busy() && !self.open_dialog {
                            self.monitor.open_preview();
                        }
                    }
                    goals::GuidedAction::ReloadProject => {
                        self.open(self.request.root.join("project.json"));
                    }
                }
            }
            return;
        }
        if let Some(goal_id) = self.guided.return_goal.clone() {
            Frame::new()
                .fill(TINT)
                .stroke(egui::Stroke::new(1_f32, ACCENT))
                .corner_radius(6.)
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(format!("<- Back to goal {goal_id}")).clicked() {
                            self.guided.selected_goal = Some(goal_id.clone());
                            self.guided.step = goals::GuidedStep::Goals;
                            self.guided.return_goal = None;
                            self.advanced_inspector = false;
                        }
                        muted(
                            ui,
                            "Inspecting evidence in Advanced Inspector. Click to return to your goal.",
                        );
                    });
                });
            ui.add_space(6.);
        }
        let title = self.view_label(
            self.request.view,
            View::ALL
                .iter()
                .find(|(v, _)| *v == self.request.view)
                .unwrap()
                .1,
        );
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 126.).max(100.);
            ui.allocate_ui(egui::vec2(width, CONTROL_HEIGHT), |ui| {
                ui.add(
                    egui::Label::new(RichText::new(&title).font(semibold(ui, 23.)).color(INK))
                        .truncate(),
                )
                .on_hover_text(&title);
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Reload   F5").clicked() {
                    self.open(self.request.root.join("project.json"));
                }
            });
        });
        if self.synthetic {
            eyebrow(ui, "ILLUSTRATION   /   SYNTHETIC PROJECT");
        }
        if self.snapshot.is_none() {
            muted(
                ui,
                "Reload this project to check for changes after the offline run.",
            );
            return;
        }
        let current_view = self.request.view;
        match current_view {
            View::Assistant => return self.assistant(ui),
            View::Autopilot => return self.autopilot_view(ui),
            View::Check => return self.framework_check(ui),
            View::Overview => {
                if self.autopilot_ask(ui) {
                    self.switch(View::Autopilot);
                    return;
                }
                if let Some(view) =
                    project::overview(ui, self.snapshot.as_ref().unwrap(), &self.request.root)
                {
                    self.switch(view);
                    return;
                }
            }
            View::Compare | View::Package | View::Doctor | View::Behavior
                if !self.import_form(ui) =>
            {
                return
            }
            _ => {}
        }
        self.browse_project(ui);
    }
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        self.collect();
        let preview = self.monitor.preview || self.choices.is_some();
        let scope = self
            .snapshot
            .as_ref()
            .filter(|_| !self.synthetic && !self.runner.busy())
            .and_then(|s| s.activity.as_ref());
        self.monitor.poll(ctx, scope);
        let approval_root =
            (self.local && !self.synthetic && !self.runner.busy() && self.snapshot.is_some())
                .then_some(self.request.root.as_path());
        let open = self.autopilot_open();
        self.autopilot.poll(ctx, approval_root, open);
        if let Some(fresh_goals) = self.approvals.poll(ctx, approval_root) {
            if let Some(snap) = self.snapshot.as_mut() {
                snap.goals = Some(fresh_goals);
            }
        }
        if self.runner.poll(ctx) {
            self.revalidate();
        }
        if !preview && ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, Key::O)) {
            self.dialog();
        }
        if !preview && !self.open_dialog && !self.runner.busy() {
            if self.local && self.advanced_inspector && !self.runner.visible && !self.patch_active()
            {
                self.browse_keys(ctx);
            }
            if ctx.input(|i| i.key_pressed(Key::Escape)) {
                if self.pending || self.open_error.is_some() {
                    self.cancel();
                } else if self.runner.visible {
                    self.runner.visible = false;
                }
            }
            if ctx.input(|i| i.key_pressed(Key::F5)) {
                if let Some(p) = self.patch.as_mut().filter(|p| p.visible) {
                    p.reload();
                } else if !self.runner.visible {
                    if self.local {
                        self.open(self.request.root.join("project.json"));
                    } else if self.home {
                        self.show_home();
                    }
                }
            }
        }
        if !preview && !self.synthetic && !self.runner.busy() {
            if let Some(path) =
                ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
            {
                if self.runner.visible && !self.open_dialog {
                    self.queue(Work::DropIntoSetup(path, self.runner.drop_profile()));
                } else {
                    self.open(path);
                }
            }
        }
        egui::SidePanel::left("nav")
            .exact_width(225.)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(RAIL)
                    .inner_margin(Margin::symmetric(14, 14)),
            )
            .show(ctx, |ui| {
                if self.choices.is_some() {
                    ui.disable();
                }
                ui.add_enabled_ui(!self.runner.busy(), |ui| {
                    let compact =
                        ui.available_height() < 665. && !self.request.root.as_os_str().is_empty();
                    let reserve = if compact { 90. } else { 66. };
                    let scroll = &mut ui.spacing_mut().scroll;
                    scroll.floating_width = 5.;
                    scroll.bar_width = 7.;
                    scroll.dormant_handle_opacity = 0.75;
                    scroll.active_handle_opacity = 1.;
                    ui.visuals_mut().widgets.inactive.bg_fill = RAIL_MUTED;
                    ui.visuals_mut().widgets.hovered.bg_fill = MINT;
                    let rail = egui::ScrollArea::vertical()
                        .max_height((ui.available_height() - reserve).max(120.))
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.rail(ui));
                    if compact && rail.content_size.y > rail.inner_rect.height() + 1. {
                        let more = rail.state.offset.y + rail.inner_rect.height() + 1.
                            < rail.content_size.y;
                        ui.scope(|ui| {
                            ui.spacing_mut().interact_size.y = 16.;
                            ui.horizontal(|ui| {
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(12., 12.),
                                    egui::Sense::hover(),
                                );
                                let c = rect.center();
                                let y = if more { 2. } else { -2. };
                                ui.painter().add(egui::Shape::line(
                                    vec![
                                        c + egui::vec2(-4., -y),
                                        c + egui::vec2(0., y),
                                        c + egui::vec2(4., -y),
                                    ],
                                    egui::Stroke::new(1.6_f32, MINT),
                                ));
                                let hint = if more {
                                    "Scroll for more tools"
                                } else {
                                    "Scroll for project views"
                                };
                                ui.label(RichText::new(hint).font(semibold(ui, 12.)).color(MINT));
                            });
                        });
                    }
                });
                self.footer(ui);
            });
        let margin = if ctx.screen_rect().width() < 940. {
            16
        } else {
            28
        };
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(CANVAS)
                    .inner_margin(Margin::symmetric(margin, 16)),
            )
            .show(ctx, |ui| {
                if self.choices.is_some() {
                    ui.disable();
                }
                if let Some(reason) = &self.open_error {
                    ui.colored_label(WARNING, reason);
                    ui.horizontal(|ui| {
                        if ui.button("Choose another path…").clicked() {
                            self.dialog();
                        }
                        if ui.button("Dismiss").clicked() {
                            self.cancel();
                        }
                    });
                }
                if self.pending && !self.reading_page {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Checking local files…");
                    });
                }
                let home = self.home && !self.runner.visible && !self.patch_active();
                if !home {
                    self.header(ui);
                }
                let mut scroll = egui::ScrollArea::vertical().id_salt((
                    home,
                    self.local,
                    self.advanced_inspector,
                    self.guided.step as u8,
                    self.demo.library,
                    self.runner.visible,
                    self.runner.busy(),
                    self.patch_active(),
                ));
                // Page navigation can keep the same view, or even the same page number
                // in another project. Reset once, leaving subsequent wheel input alone.
                let page_id = ui.make_persistent_id("displayed-page");
                let page = egui::Id::new((
                    &self.request.root,
                    &self.request.revision,
                    self.advanced_inspector,
                    self.guided.step as u8,
                    self.request.view as u8,
                    self.request.offset,
                    self.serial,
                ));
                if ui.data_mut(|state| {
                    let changed = state.get_temp::<egui::Id>(page_id) != Some(page);
                    state.insert_temp(page_id, page);
                    changed
                }) {
                    scroll = scroll.vertical_scroll_offset(0.);
                }
                scroll.auto_shrink([false, false]).show(ui, |ui| {
                    if home {
                        self.home(ui);
                        return;
                    }
                    card().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        if self.runner.visible {
                            ui.add_enabled_ui(!self.pending, |ui| {
                                project_style(ui);
                                if let Some(root) = self.runner.ui(ui, &self.request.root) {
                                    self.open(root);
                                }
                            });
                        } else if let Some(p) = self.patch.as_mut().filter(|p| p.visible) {
                            p.ui(ui, self.maintainer);
                        } else if self.local {
                            ui.scope(|ui| {
                                project_style(ui);
                                self.project(ui);
                            });
                        } else {
                            self.demo.show(ui, self.maintainer);
                        }
                    });
                });
            });
        if self.choices.is_some() {
            self.choice_dialog(ctx);
        } else {
            self.activity_dialog(ctx);
        }
        if self.open_dialog {
            let frame = Frame::popup(&ctx.style())
                .inner_margin(18)
                .corner_radius(10.);
            let modal = egui::Modal::new("open".into())
                .frame(frame)
                .show(ctx, |ui| {
                    project_style(ui);
                    ui.set_width((ctx.screen_rect().width() - 60.).clamp(240., 510.));
                    ui.heading("Open a project or start setup");
                    let label =
                        ui.label(RichText::new("File or folder path").font(semibold(ui, 15.)));
                    let field = ui
                        .add(
                            project_input(&mut self.path)
                                .desired_width(f32::INFINITY)
                                .hint_text("Paste a file or folder path"),
                        )
                        .labelled_by(label.id);
                    if self.focus_path {
                        field.request_focus();
                        self.focus_path = false;
                    }
                    #[cfg(windows)]
                    ui.horizontal(|ui| {
                        for (folder, label) in [(false, "Browse file…"), (true, "Browse folder…")]
                        {
                            if ui.button(label).clicked() {
                                let picker = rfd::FileDialog::new();
                                let selected = if folder {
                                    picker.pick_folder()
                                } else {
                                    picker.pick_file()
                                };
                                if let Some(path) = selected {
                                    self.path = path.display().to_string();
                                }
                            }
                        }
                    });
                    muted(
                        ui,
                        "Saved project  ·  Open the project folder or project.json.",
                    );
                    muted(
                        ui,
                        "New setup  ·  Choose a framework, sledgehammer.toml or game EXE.",
                    );
                    ui.separator();
                    ui.horizontal(|ui| {
                        let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        let ready = !self.path.trim().trim_matches('"').trim().is_empty();
                        let submit = ui
                            .add_enabled_ui(ready, |ui| primary(ui, "Continue"))
                            .inner
                            .clicked();
                        if ready && (submit || enter) {
                            self.open(PathBuf::from(self.path.trim().trim_matches('"')));
                        }
                        if ui.button("Cancel").clicked() {
                            self.open_dialog = false;
                        }
                    });
                });
            if modal.should_close() {
                self.open_dialog = false;
            }
        }
        if let Some(path) = &self.screenshot {
            self.frames += 1;
            if self.frames == 3 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            if let Some(image) = ctx.input(|i| {
                i.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            }) {
                if let Err(e) = crate::save_image(path, &image) {
                    eprintln!("Screenshot failed: {e}");
                    std::process::exit(1);
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod keyboard {
    use super::*;
    use eframe::App;
    use egui::{
        accesskit::{Node, Role, TreeUpdate},
        Event, Modifiers,
    };

    struct Harness {
        ctx: Context,
        app: Desktop,
        scale: f32,
    }
    impl Harness {
        fn frame(&mut self, events: Vec<Event>) -> TreeUpdate {
            self.sized_frame(events, egui::vec2(840., 540.))
        }
        fn sized_frame(&mut self, events: Vec<Event>, size: egui::Vec2) -> TreeUpdate {
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(self.scale);
            let output = self.ctx.run(input, |ctx| {
                self.app.update(ctx, &mut eframe::Frame::_new_kittest())
            });
            assert_eq!(output.pixels_per_point, self.scale);
            output.platform_output.accesskit_update.unwrap()
        }
        fn key(&mut self, key: Key, modifiers: Modifiers) -> TreeUpdate {
            self.frame(
                [true, false]
                    .map(|pressed| Event::Key {
                        key,
                        physical_key: None,
                        pressed,
                        repeat: false,
                        modifiers,
                    })
                    .into(),
            )
        }
        fn click(&mut self, label: &str) {
            let tree = self.frame(vec![]);
            let node = find(&tree, label);
            self.click_node(node, label);
        }
        fn focus_input(&mut self, label: &str) {
            let tree = self.frame(vec![]);
            let input = tree
                .nodes
                .iter()
                .map(|(_, n)| n)
                .find(|n| {
                    n.role() == Role::TextInput
                        && n.labelled_by().iter().any(|id| {
                            tree.nodes
                                .iter()
                                .any(|(other, v)| other == id && v.value() == Some(label))
                        })
                })
                .unwrap();
            self.click_node(input, label);
        }
        fn click_node(&mut self, node: &Node, label: &str) {
            let r = node.bounds().unwrap();
            assert!(
                r.x0 >= 0. && r.x1 <= 840. && r.y0 >= 0. && r.y1 <= 540.,
                "{label} outside viewport {r:?}"
            );
            let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
            for pressed in [true, false] {
                self.frame(vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Primary,
                        modifiers: Modifiers::NONE,
                    },
                ]);
            }
        }
    }
    fn find<'a>(tree: &'a TreeUpdate, label: &str) -> &'a Node {
        tree.nodes
            .iter()
            .map(|(_, n)| n)
            .find(|n| n.label() == Some(label) || n.value() == Some(label))
            .unwrap_or_else(|| panic!("missing {label}"))
    }
    #[test]
    fn project_header_and_long_actions_fit_compact_windows() {
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
        mock_profile(&mut app);
        let snapshot = app.snapshot.as_mut().unwrap();
        let name = "Sample".repeat(9);
        snapshot.profile.as_mut().unwrap().framework_name = name.clone();
        snapshot.revision = "a".repeat(64);
        snapshot.exe = format!("{}.exe", "sample".repeat(40));
        let mut h = Harness {
            app,
            ctx,
            scale: 2.,
        };
        h.frame(vec![]);
        let tree = h.frame(vec![]);
        let action = format!("{name} check");
        let item = tree
            .nodes
            .iter()
            .map(|(_, node)| node)
            .find(|node| {
                node.label() == Some(action.as_str()) && node.bounds().is_some_and(|b| b.x1 <= 225.)
            })
            .expect("complete grouped action");
        let bounds = item.bounds().unwrap();
        assert!(bounds.y1 - bounds.y0 > 31. && bounds.x1 <= 225.);
        assert!(find(&tree, "rev aaaaaaaa").bounds().unwrap().x1 <= 840.);
        assert!(!tree
            .nodes
            .iter()
            .any(|(_, n)| matches!(n.label(), Some("Maintainer" | "Mod author"))));
    }

    #[test]
    fn project_keyboard_and_demo_accessibility() {
        for scale in [1., 2.] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let app = Desktop::new(&ctx, Launch::Example(false), false, None, false);
            let mut h = Harness { app, ctx, scale };
            h.frame(vec![]);
            h.click("Maintainer");
            assert!(h.app.maintainer);
            h.click("Library example");
            assert!(h.app.demo.library);
            for (role, title) in [
                ("Mod author", "Release D restores writing"),
                ("Maintainer", "Independent review restores health.set"),
            ] {
                h.click(role);
                h.click("A to B");
                let tree = h.frame(vec![]);
                find(
                    &tree,
                    if role == "Maintainer" {
                        "Getter moved into the old setter location"
                    } else {
                        "Vitals HUD stays compatible"
                    },
                );
                h.click("B to C");
                find(&h.frame(vec![]), "Held");
                h.click("Re-review C");
                let tree = h.frame(vec![]);
                find(&tree, title);
                for label in [
                    "Package ID",
                    "Anchor key",
                    "Purpose",
                    "Result",
                    "health.get",
                    "health.set",
                    "health.value",
                    "Held in C, restored in D",
                ] {
                    let r = find(&tree, label).bounds().unwrap();
                    assert!(r.x0 >= 225. && r.x1 <= 840., "{label} clipped {r:?}");
                }
                if role == "Maintainer" {
                    find(&tree, "RVA 0x1040 unchanged");
                    find(&tree, "0x28 unchanged");
                }
            }
            h.click("B to C");
            let tree = h.frame(vec![]);
            find(&tree, "Health field moved");
            let initial = find(&tree, "What is an anchor?").bounds().unwrap().y0;
            h.frame(vec![
                Event::PointerMoved(egui::pos2(500., 380.)),
                Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0., -600.),
                    modifiers: Modifiers::NONE,
                },
            ]);
            for _ in 0..10 {
                h.frame(vec![]);
            }
            let tree = h.frame(vec![]);
            let r = find(&tree, "What is an anchor?").bounds().unwrap();
            assert!(
                r.y0 < initial && r.y0 >= 0. && r.y1 <= 540.,
                "scroll {initial} {r:?}"
            );
            h.key(
                Key::O,
                Modifiers {
                    ctrl: true,
                    command: true,
                    ..Default::default()
                },
            );
            let tree = h.frame(vec![]);
            let (_, entry) = tree.nodes.iter().find(|(id, _)| *id == tree.focus).unwrap();
            assert_eq!(entry.role(), Role::TextInput);
            assert!(entry.labelled_by().iter().any(|label| {
                tree.nodes
                    .iter()
                    .any(|(id, n)| id == label && n.value() == Some("File or folder path"))
            }));
            let r = entry.bounds().unwrap();
            assert!(r.x0 >= 0. && r.x1 <= 840. && r.y0 >= 0. && r.y1 <= 540.);
            h.key(Key::Tab, Modifiers::NONE);
            let tab = h.frame(vec![]);
            assert_ne!(tree.focus, tab.focus);
            assert!(tab.nodes.iter().any(|(id, n)| *id == tab.focus
                && matches!(
                    n.label(),
                    Some("Browse file…" | "Browse folder…" | "Continue" | "Cancel")
                )));
            h.app.path = "must-not-open".into();
            for _ in 0..5 {
                let tree = h.frame(vec![]);
                if tree
                    .nodes
                    .iter()
                    .any(|(id, n)| *id == tree.focus && n.label() == Some("Cancel"))
                {
                    h.key(Key::Enter, Modifiers::NONE);
                    break;
                }
                h.key(Key::Tab, Modifiers::NONE);
            }
            assert!(!h.app.open_dialog && !h.app.local && !h.app.pending);
            h.key(
                Key::O,
                Modifiers {
                    ctrl: true,
                    command: true,
                    ..Default::default()
                },
            );
            h.frame(vec![]);
            assert!(h.app.open_dialog);
            h.key(Key::Escape, Modifiers::NONE);
            assert!(!h.app.open_dialog);
        }
    }

    #[test]
    fn portable_patch_keyboard_and_reload_are_isolated() {
        let temp = tempfile::tempdir().unwrap();
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Example(false), false, None, false);
        app.patch = Some(crate::patch::Patch::new(&ctx, temp.path().to_owned()));
        let mut h = Harness {
            app,
            ctx,
            scale: 2.,
        };
        h.frame(vec![]);
        for _ in 0..8 {
            h.key(Key::Tab, Modifiers::NONE);
            let tree = h.frame(vec![]);
            if tree
                .nodes
                .iter()
                .any(|(id, n)| *id == tree.focus && n.label() == Some("Patch example"))
            {
                h.key(Key::Enter, Modifiers::NONE);
                break;
            }
        }
        assert!(h.app.patch_active());
        assert_eq!(h.app.patch.as_ref().unwrap().selection(), ("C", 1));
        h.click("Release D");
        h.key(Key::F5, Modifiers::NONE);
        assert_eq!(h.app.patch.as_ref().unwrap().selection(), ("D", 3));
        assert!(h.app.request.root.as_os_str().is_empty());
        assert!(h.app.snapshot.is_none());
        h.click("Project setup");
        assert!(!h.app.patch_active() && h.app.runner.visible);
        assert!(h.app.request.root.as_os_str().is_empty());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    fn settle(app: &mut Desktop) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.pending {
            app.collect();
            assert!(std::time::Instant::now() < until, "reader did not complete");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    fn mock_profile(app: &mut Desktop) {
        let s = app.snapshot.as_mut().unwrap();
        s.exe = "Sample.exe".into();
        s.suggested_exe = Some("local/Sample.exe".into());
        s.profile = Some(crate::profiles::Profile {
            installed: true,
            check: true,
            exe: s.exe.clone(),
            framework_name: "Example".into(),
            ..Default::default()
        });
    }
    fn fixture_card(name: &str, extra: serde_json::Value) -> Result<serde_json::Value, String> {
        let mut item =
            serde_json::json!({"slug":name,"title":name,"framework_name":name,"theme":"forest"});
        item.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Ok(item)
    }

    #[test]
    fn home_and_readiness_fit_small_windows_without_private_paths() {
        for scale in [1., 2.] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let app = Desktop::new(&ctx, Launch::Home, false, None, true);
            let mut h = Harness { ctx, app, scale };
            assert!(h.app.cards.is_none() && !h.app.pending && h.app.patch.is_none());
            h.app.cards = Some(vec![
                fixture_card(
                    "Example",
                    serde_json::json!({"exe":"Sample.exe","mode":"Local"}),
                ),
                fixture_card("Other", serde_json::json!({})),
            ]);
            h.frame(vec![]);
            let tree = h.frame(vec![]);
            for label in [
                "Home",
                "Set up Example · Local",
                "Set up Other",
                "Open existing…",
                "Custom project",
                "Waiting for game files",
                "Choose Sample.exe",
            ] {
                let r = find(&tree, label).bounds().unwrap();
                assert!(
                    r.x0 >= 0. && r.x1 <= 840. && r.y0 >= 0. && r.y1 <= 540.,
                    "{label} clipped {r:?}"
                );
            }
            h.app.cards = Some(vec![
                fixture_card("Example", serde_json::json!({"existing_project":"saved"})),
                fixture_card("Example", serde_json::json!({"ready":true})),
            ]);
            let tree = h.frame(vec![]);
            find(&tree, "Open project");
            find(&tree, "Ready to set up");
            h.app.cards = Some(vec![
                fixture_card(
                    "Example",
                    serde_json::json!({"size_bytes":1234,"ready":false}),
                ),
                fixture_card("Example", serde_json::json!({"context":false,"ready":true})),
            ]);
            let missing = h.frame(vec![]);
            find(&missing, "Choose a project folder");
            find(&missing, "Ready without framework files");
            h.app.cards = Some(vec![
                fixture_card(
                    "Example",
                    serde_json::json!({"size_bytes":1234,"ready":false,"missing_pair":true}),
                ),
                fixture_card(
                    "Example",
                    serde_json::json!({"missing_pair":true,"existing_project":"saved"}),
                ),
            ]);
            let missing = h.frame(vec![]);
            find(&missing, "Reopen the framework manifest");
            find(&missing, "Open project");
            h.key(Key::F5, Modifiers::NONE);
            assert!(!h.app.pending);
        }
    }

    #[test]
    fn identical_cards_and_overview_identify_profiles_without_source_paths() {
        for scale in [1., 2.] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            let mut h = Harness { ctx, app, scale };
            let tree = h.frame(vec![]);
            assert!(tree
                .nodes
                .iter()
                .any(|(_, n)| n.value().is_some_and(|v| v.contains("remains readable"))));
            let s = h.app.snapshot.as_mut().unwrap();
            s.overview.has_profile = false;
            s.recorded_framework = Some(("studio".into(), "one".into()));
            let tree = h.frame(vec![]);
            find(&tree, "Recorded IDs · Framework studio · Profile one");
            assert!(h.app.snapshot.as_ref().unwrap().profile.is_none());
            let s = h.app.snapshot.as_mut().unwrap();
            s.overview.has_profile = true;
            s.profile = Some(crate::profiles::Profile {
                framework_name: "Studio".into(),
                title: "Example".into(),
                slug: "one".into(),
                root: "hidden-source".into(),
                ..Default::default()
            });
            let tree = h.frame(vec![]);
            find(&tree, "Matched framework metadata · Studio · Example (one)");
            assert!(!tree
                .nodes
                .iter()
                .any(|(_, n)| n.value().is_some_and(|v| v.contains("hidden-source"))));
            h.app.show_home();
            h.app.cards = Some(
                ["one", "two"]
                    .map(|slug| {
                        fixture_card(
                            "Studio",
                            serde_json::json!({"title":"Example","mode":"Local","slug":slug}),
                        )
                    })
                    .into(),
            );
            h.frame(vec![]);
            let tree = h.frame(vec![]);
            for slug in ["one", "two"] {
                let bounds = find(&tree, &format!("Set up Studio · Local · {slug}"))
                    .bounds()
                    .unwrap();
                assert!(bounds.x1 <= 840. && bounds.y1 <= 540.);
            }
        }
    }

    #[test]
    fn dynamic_cards_reload_and_profile_choice_preserve_the_workspace() {
        use crate::runner::setup::{classify, Route};
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Example(false), false, None, false);
            let (send, jobs) = mpsc::channel();
            let (reply, receive) = mpsc::channel();
            app.send = send;
            app.receive = receive;
            app.show_home();
            let mut h = Harness { app, ctx, scale };
            let (id, Work::Cards) = jobs.try_recv().unwrap() else {
                panic!()
            };
            reply.send((id, Ok(reader::Loaded::Cards(vec![])))).unwrap();
            h.sized_frame(vec![], size);
            let tree = h.sized_frame(vec![], size);
            find(&tree, "Open framework…");
            find(&tree, "Custom project");
            h.key(Key::F5, Modifiers::NONE);
            let (next, Work::Cards) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert!(next > id);
            reply
                .send((
                    next,
                    Ok(reader::Loaded::Cards(vec![
                        fixture_card(
                            "Third",
                            serde_json::json!({"title":"Long".repeat(100),"mode":"Test"}),
                        ),
                        Err("Invalid profile".into()),
                        fixture_card("Extra", serde_json::json!({})),
                    ])),
                ))
                .unwrap();
            reply.send((id, Ok(reader::Loaded::Cards(vec![])))).unwrap();
            let tree = h.sized_frame(vec![], size);
            find(&tree, "Set up Third · Test");
            find(&tree, "Setup needs attention");
            assert_eq!(h.app.cards.as_ref().unwrap().len(), 3);
            h.frame(vec![]);
            h.click("Set up Third · Test");
            let (id, Work::Preset(slug)) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(slug, "Third");
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(
                tmp.path().join("sledgehammer.toml"),
                r#"schema=1
id="test"
name="Studio"
[[profiles]]
id="one"
title="Sample"
exe="Sample.exe"
mode="First"
[[profiles]]
id="two"
title="Sample"
exe="Sample.exe"
mode="Second"
"#,
            )
            .unwrap();
            let forms = || {
                let Route::Choices(forms) = classify(tmp.path()).unwrap() else {
                    panic!()
                };
                forms
            };
            let choices = forms();
            let label = choices[0].choice_label();
            h.app.draft = "Keep draft".into();
            reply
                .send((id, Ok(reader::Loaded::Choices(choices, false))))
                .unwrap();
            h.sized_frame(vec![], size);
            find(&h.sized_frame(vec![], size), "Choose a profile");
            h.key(Key::O, Modifiers::COMMAND);
            assert!(!h.app.open_dialog);
            h.key(Key::Escape, Modifiers::NONE);
            assert!(h.app.choices.is_none() && h.app.home && !h.app.runner.visible);
            assert_eq!(h.app.draft, "Keep draft");
            assert_eq!(h.app.serial, id);
            h.app.choices = Some((forms(), false));
            h.frame(vec![]);
            h.frame(vec![]);
            h.click(&label);
            assert!(h.app.choices.is_none() && h.app.runner.visible);
        }
    }

    #[test]
    fn open_and_setup_controls_share_height_and_enter_only_opens() {
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Example(false), false, None, false);
            app.synthetic = false;
            let (send, jobs) = mpsc::channel();
            app.send = send;
            app.runner.visible = true;
            let mut h = Harness { ctx, app, scale };
            let setup = h.sized_frame(vec![], size);
            let check_height = |node: &Node| {
                let rect = node.bounds().unwrap();
                assert!(
                    (rect.y1 - rect.y0 - CONTROL_HEIGHT as f64).abs() <= 0.5,
                    "{rect:?}"
                );
            };
            check_height(
                setup
                    .nodes
                    .iter()
                    .map(|(_, node)| node)
                    .find(|node| node.role() == Role::TextInput)
                    .unwrap(),
            );
            h.app.open_dialog = true;
            h.app.focus_path = true;
            h.app.path.clear();
            h.sized_frame(vec![], size);
            let tree = h.sized_frame(vec![], size);
            let field = &tree
                .nodes
                .iter()
                .find(|(id, _)| *id == tree.focus)
                .unwrap()
                .1;
            assert_eq!(field.role(), Role::TextInput);
            check_height(field);
            let button = find(&tree, "Continue");
            check_height(button);
            assert!(button.is_disabled());
            h.key(Key::Enter, Modifiers::NONE);
            assert!(jobs.try_recv().is_err());
            h.app.path = "sample/project.json".into();
            h.app.focus_path = true;
            h.sized_frame(vec![], size);
            h.key(Key::Enter, Modifiers::NONE);
            assert!(
                matches!(jobs.try_recv(), Ok((_, Work::Open(path))) if path == std::path::Path::new("sample/project.json"))
            );
            assert!(!h.app.runner.busy());
        }
    }

    #[test]
    fn open_is_transactional_and_stale_replies_cannot_replace_a_project() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(
            &ctx,
            Launch::Path(root.join("project.json")),
            false,
            None,
            false,
        );
        settle(&mut app);
        assert!(app.local && !app.home, "{:?}", app.open_error);
        assert_eq!(app.snapshot.as_ref().unwrap().exe, "sample.exe");
        let revision = app.request.revision.clone();
        app.open(tmp.path().join("missing"));
        settle(&mut app);
        assert!(app.open_error.is_some());
        assert!(app.local && app.snapshot.is_some());
        assert_eq!(app.request.revision, revision);
        app.queue(Work::Preset("custom".into()));
        app.cancel();
        app.open(root.clone());
        settle(&mut app);
        assert!(!app.runner.visible && app.local);
        assert_eq!(app.request.revision, revision);
        // Simulate a framework project for navigation only. No helper runs.
        mock_profile(&mut app);
        app.switch(View::Check);
        assert_eq!(app.draft, "local/Sample.exe");
        app.draft = "long folder/".repeat(100);
        let mut h = Harness {
            ctx,
            app,
            scale: 2.,
        };
        h.frame(vec![]);
        let tree = h.frame(vec![]);
        find(&tree, "Example check");
        assert!(!tree
            .nodes
            .iter()
            .any(|(_, n)| n.label() == Some("Example diagnostics")));
        let r = find(&tree, "Check Example").bounds().unwrap();
        assert!(r.x1 <= 840. && r.y1 <= 540., "check button clipped {r:?}");
        assert!(!h.app.pending && h.app.request.input.is_empty());
        h.app.queue(Work::Preset("custom".into()));
        settle(&mut h.app);
        assert!(h.app.runner.visible && h.app.snapshot.is_some());
        h.key(Key::Escape, Modifiers::NONE);
        assert!(h.app.local && !h.app.runner.visible);
    }

    #[test]
    fn pager_tabs_follow_visual_order_for_offset_and_cursor_pages() {
        for (scale, fallback) in [(1., false), (2., true)] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            if fallback {
                ctx.set_fonts(egui::FontDefinitions::default());
                ctx.style_mut(|style| {
                    style
                        .text_styles
                        .insert(egui::TextStyle::Heading, egui::FontId::proportional(22.));
                });
            }
            app.request.view = View::Investigate;
            app.request.offset = 123456;
            let s = app.snapshot.as_mut().unwrap();
            s.overview.locations = 654321;
            s.page.grid = vec![data::GridRow::default(); 8];
            let mut h = Harness { ctx, app, scale };
            for width in [840., 1120., 1360.] {
                let size = egui::vec2(width, if width == 840. { 540. } else { 760. });
                h.sized_frame(vec![], size);
                let tree = h.sized_frame(vec![], size);
                let bounds = |label| find(&tree, label).bounds().unwrap();
                let go = bounds("Go");
                assert!(
                    (go.x1 - bounds("Reload   F5").x1 + 10.).abs() <= 1. && go.y1 - go.y0 >= 34.,
                    "{width}: {go:?}"
                );
                let mut prev = 0.;
                for label in [
                    "First",
                    "Previous",
                    "Next",
                    "Last",
                    "Page",
                    "of 81,791",
                    "Go",
                ] {
                    let b = bounds(label);
                    assert!(
                        b.x0 >= prev && b.x1 <= width as f64 && b.y1 >= go.y0 && b.y0 <= go.y1,
                        "{label} {b:?}, {go:?}"
                    );
                    prev = b.x1;
                }
                let range = bounds("123,457–123,464 of 654,321 locations");
                if width >= 1120. {
                    assert!(
                        range.y1 >= go.y0 && range.y0 <= go.y1,
                        "{width} {range:?} {go:?}"
                    );
                }
            }
            let check_order = |h: &mut Harness, expected: &[&str]| {
                let mut i = 0;
                for _ in 0..60 {
                    h.key(Key::Tab, Modifiers::NONE);
                    let t = h.frame(vec![]);
                    let Some((_, node)) = t.nodes.iter().find(|(id, _)| *id == t.focus) else {
                        continue;
                    };
                    if i == 0 && node.label() != Some(expected[0]) {
                        continue;
                    }
                    if expected[i] == "Page" {
                        assert_eq!(node.role(), Role::TextInput);
                        assert!(node.labelled_by().iter().any(|label| t
                            .nodes
                            .iter()
                            .any(|(id, n)| id == label && n.value() == Some("Page"))));
                    } else {
                        assert_eq!(node.label(), Some(expected[i]));
                    }
                    i += 1;
                    if i == expected.len() {
                        return;
                    }
                }
                panic!("Tab did not reach {}", expected[i]);
            };
            check_order(&mut h, &["First", "Previous", "Next", "Last", "Page", "Go"]);
            h.app.request.view = View::Evidence;
            h.app.request.evidence_mode = data::EvidenceMode::Key;
            h.app.request.input = "sample.key".into();
            h.app.request.offset = 8;
            h.app.history.push(None);
            let s = h.app.snapshot.as_mut().unwrap();
            s.observations = true;
            s.page.total = 24;
            s.page.next = Some("next".into());
            h.frame(vec![]);
            check_order(&mut h, &["Previous", "Next"]);
        }
    }
    #[test]
    fn direct_jump_location_and_return_use_one_request_each() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let manifest = root.join("project.json");
        let before = std::fs::read(&manifest).unwrap();
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Path(root), false, None, false);
        settle(&mut app);
        // Exercise the Advanced Inspector Overview -> Investigate queue flow.
        app.advanced_inspector = true;
        // Intercept requests after loading a synthetic fixture. No real project or helper.
        let (send, jobs) = mpsc::channel();
        let (replies, receive) = mpsc::channel();
        app.send = send;
        app.receive = receive;
        let snapshot = app.snapshot.as_mut().unwrap();
        snapshot.overview.locations = 11042;
        snapshot.overview.sessions = 2;
        snapshot.overview.functions = 125123;
        let mut h = Harness {
            ctx,
            app,
            scale: 2.,
        };
        h.frame(vec![]);
        let overview = h.frame(vec![]);
        for text in [
            "Candidate functions",
            "125,123",
            "Verified recordings",
            "11,042",
        ] {
            let r = find(&overview, text).bounds().unwrap();
            assert!(
                r.x0 >= 225. && r.x1 <= 840. && r.y1 <= 540.,
                "{text} clipped {r:?}"
            );
        }
        h.app.request.view = View::Investigate;
        h.app.investigation.page = "1".into();
        h.frame(vec![]);
        h.app.investigation.page = "1382".into();
        h.click("Go");
        assert!(h.app.error.as_deref().unwrap().contains("1,381"));
        assert!(jobs.try_recv().is_err());
        h.app.investigation.page = "1381".into();
        h.focus_input("Page");
        h.key(Key::Enter, Modifiers::NONE);
        let respond = |h: &mut Harness, page: usize, input: &str| {
            let (id, Work::Read(q)) = jobs.try_recv().expect("expected a single direct request")
            else {
                panic!()
            };
            assert!(jobs.try_recv().is_err() && h.app.history.is_empty());
            assert_eq!(q.offset, (page - 1) * data::LIMIT);
            assert_eq!(q.input, input);
            assert_eq!(q.cursor.is_some(), page != 1);
            let snapshot = h.app.snapshot.take().unwrap();
            replies
                .send((id, Ok(reader::Loaded::Page(q, Box::new(snapshot)))))
                .unwrap();
            h.app.collect();
            h.frame(vec![]);
        };
        respond(&mut h, 1381, "");
        find(&h.frame(vec![]), "11,041–11,042 of 11,042 locations");
        let default_size = egui::vec2(1120., 760.);
        h.sized_frame(vec![], default_size);
        let tree = h.sized_frame(vec![], default_size);
        let range = find(&tree, "11,041–11,042 of 11,042 locations")
            .bounds()
            .unwrap();
        let go = find(&tree, "Go").bounds().unwrap();
        for size in [
            egui::vec2(840., 540.),
            default_size,
            egui::vec2(1360., 820.),
        ] {
            h.sized_frame(vec![], size);
            let t = h.sized_frame(vec![], size);
            let right = find(&t, "Reload   F5").bounds().unwrap().x1;
            let clear = find(&t, "Clear").bounds().unwrap();
            let go = find(&t, "Go").bounds().unwrap();
            assert!(
                (clear.x1 - right).abs() <= 1.,
                "{size:?}  {clear:?}  {right}"
            );
            assert!(
                (go.x1 - right + 10.).abs() <= 1. && go.x1 - go.x0 >= 42. && go.y1 - go.y0 >= 34.,
                "{size:?}  {go:?} {right}"
            );
        }
        assert!(
            go.x1 < 1120. && go.y0 <= range.y1 && range.y0 <= go.y1,
            "{range:?}, {go:?}"
        );
        h.frame(vec![]);
        h.click("Previous");
        respond(&mut h, 1380, "");
        h.click("Next");
        respond(&mut h, 1381, "");
        h.app.snapshot.as_mut().unwrap().page.grid = vec![data::GridRow {
            key: Some("0xAA".into()),
            cells: ["0xAA", "2", "3", "1", "0"].map(str::to_owned).into(),
            facts: vec![("Next check".into(), "Review the sample".into())],
        }];
        let queue = h.frame(vec![]);
        find(&queue, "Copy location");
        h.click("Open 0xAA");
        respond(&mut h, 1, "0xAA");
        h.click("Back to queue");
        respond(&mut h, 1381, "");
        h.app.draft = "0x1030".into();
        h.focus_input("Find a location");
        h.key(Key::Enter, Modifiers::NONE);
        respond(&mut h, 1, "0x1030");
        h.click("Back to queue");
        respond(&mut h, 1381, "");
        assert_eq!(std::fs::read(manifest).unwrap(), before);
    }

    #[test]
    fn focused_location_shows_next_check_without_table_or_repeated_location() {
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.request.view = View::Investigate;
            app.request.input = "0x1040".into();
            app.draft.clone_from(&app.request.input);
            let s = app.snapshot.as_mut().unwrap();
            s.observations = true;
            s.page = data::Results {
                headline: "Investigation at 0x1040".into(),
                total: 1,
                grid: vec![data::GridRow {
                    key: Some("0x1040".into()),
                    cells: ["0x1040", "512", "128", "2", "4", "12"]
                        .map(str::to_owned)
                        .into(),
                    facts: vec![
                        ("Next check".into(), "Compare another session".into()),
                        ("Location".into(), "main+0x1040".into()),
                        ("Saved cue".into(), "Sample cue".into()),
                        ("Direct citation".into(), "Record A".into()),
                        ("Further records".into(), "Record B".into()),
                        ("Limitations".into(), "Activity only".into()),
                    ],
                }],
                rows: vec![("Raw".into(), "Hidden detail".into())],
                ..Default::default()
            };
            let mut h = Harness { app, ctx, scale };
            h.sized_frame(vec![], size);
            let tree = h.sized_frame(vec![], size);
            for label in [
                "Back to queue",
                "Location 0x1040",
                "View evidence",
                "Find",
                "Copy location",
                "Next check",
                "Compare another session",
                "Leaf hits",
                "Sessions",
                "Windows",
                "Typed",
            ] {
                let r = find(&tree, label).bounds().unwrap();
                assert!(
                    r.x0 >= 200. && r.x1 <= size.x as f64 && r.y1 <= size.y as f64,
                    "{label} {r:?}"
                );
            }
            assert!(!tree.nodes.iter().any(|(_, node)| node
                .value()
                .is_some_and(|text| text.starts_with("Showing")
                    || text == "Investigation at 0x1040"
                    || text == "Hidden detail")
                || node.label() == Some("Open 0x1040")));
            if scale == 1. {
                for label in ["Record A", "Record B", "Identifiers", "Original detail"] {
                    find(&tree, label);
                }
            }
        }
    }
    #[test]
    fn clearing_name_search_is_local_and_keeps_the_selected_mode() {
        for contains in [false, true] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.synthetic = false;
            let (send, jobs) = mpsc::channel();
            app.send = send;
            app.switch(View::Search);
            let mut h = Harness {
                ctx,
                app,
                scale: 1.,
            };
            h.frame(vec![]);
            if contains {
                h.click("Contains");
            }
            h.app.draft = "test".into();
            h.click("Search");
            let (_, Work::Read(query)) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(query.contains, contains);
            h.app
                .snapshot
                .as_mut()
                .unwrap()
                .page
                .grid
                .push(data::GridRow::default());
            h.app.error = Some("Earlier failure".into());
            h.click("Clear");
            assert!(!h.app.pending && h.app.error.is_none() && h.app.draft.is_empty());
            assert!(h.app.snapshot.as_ref().unwrap().page.grid.is_empty());
            h.app.switch(View::Assistant);
            h.app.switch(View::Search);
            h.frame(vec![]);
            assert!(jobs.try_recv().is_err());
            h.app.draft = "next".into();
            h.click("Search");
            let (_, Work::Read(query)) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(query.contains, contains);
        }
    }
    #[test]
    fn browse_all_names_is_explicit_and_cross_tab_evidence_preserves_the_directory() {
        use data::EvidenceMode;
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
        app.synthetic = false;
        let (send, jobs) = mpsc::channel();
        let (reply, receive) = mpsc::channel();
        app.send = send;
        app.receive = receive;
        app.snapshot.as_mut().unwrap().observations = false;
        app.switch(View::Evidence);
        app.snapshot.as_mut().unwrap().observations = true;
        app.request.offset = 8;
        app.request.input = "test".into();
        app.snapshot.as_mut().unwrap().page.grid = vec![data::GridRow::default(); 8];
        app.draft = "test".into();
        app.browse.active.selected = 1;
        let mut h = Harness {
            ctx,
            app,
            scale: 2.,
        };
        h.frame(vec![]);
        h.app.draft = "unsent".into();
        h.click("Browse keys");
        assert_eq!(h.app.draft, "unsent");
        h.app
            .show_evidence("test.specific".into(), EvidenceMode::Key);
        let (late, Work::Read(delayed)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        h.click("Browse keys");
        assert!(!h.app.pending);
        reply
            .send((
                late,
                Ok(reader::Loaded::Page(
                    delayed,
                    Box::new(crate::demo::overview()),
                )),
            ))
            .unwrap();
        h.frame(vec![]);
        assert_eq!(h.app.request.evidence_mode, EvidenceMode::Browse);
        assert_eq!(h.app.request.offset, 8);
        assert_eq!(h.app.browse.active.selected, 1);
        assert_eq!(h.app.draft, "test");
        h.app.switch(View::Search);
        h.frame(vec![]);
        assert!(jobs.try_recv().is_err());
        h.click("Browse all names");
        let (_, Work::Read(names)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        assert!(names.input.is_empty() && names.contains);
        h.app.cancel();
        h.app.show_evidence("0x1040".into(), EvidenceMode::Function);
        let (id, Work::Read(function)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        let s = h.app.snapshot.take().unwrap();
        reply
            .send((id, Ok(reader::Loaded::Page(function, Box::new(s)))))
            .unwrap();
        h.frame(vec![]);
        h.click("Browse keys");
        let (id, Work::Read(directory)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(directory.evidence_mode, EvidenceMode::Browse);
        assert_eq!(directory.offset, 8);
        assert_eq!(directory.input, "test");
        let mut s = h.app.snapshot.take().unwrap();
        s.page.total = 20;
        s.page.grid = vec![data::GridRow::default(); 8];
        reply
            .send((id, Ok(reader::Loaded::Page(directory, Box::new(s)))))
            .unwrap();
        h.frame(vec![]);
        assert_eq!(h.app.browse.active.selected, 1);
        assert_eq!(h.app.draft, "test");
        h.click("Browse keys");
        assert!(jobs.try_recv().is_err());
        assert_eq!(h.app.request.offset, 8);
    }
    #[test]
    fn custom_queue_restores_page_selection_and_keeps_applied_filter_on_error() {
        use data::{QueueFilter as Filter, QueueSort as Sort};
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
        app.synthetic = false;
        let (send, jobs) = mpsc::channel();
        let (reply, receive) = mpsc::channel();
        app.send = send;
        app.receive = receive;
        app.switch(View::Investigate);
        let (first, Work::Read(_)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        app.show_home();
        let (_, Work::Cards) = jobs.try_recv().unwrap() else {
            panic!()
        };
        app.switch(View::Investigate);
        let (again, Work::Read(_)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        assert!(first < again);
        app.cancel();
        app.apply_queue(Filter::MultipleSessions, Sort::Leaf);
        let mut h = Harness {
            ctx,
            app,
            scale: 2.,
        };
        let respond = |h: &mut Harness, offset, limit, query: &str| {
            let (id, Work::Read(q)) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!((q.offset, q.limit), (offset, limit));
            assert_eq!(q.queue_filter, Filter::MultipleSessions);
            assert_eq!(q.queue_sort, Sort::Leaf);
            assert_eq!(q.input, query);
            assert!(q.cursor.is_none());
            let mut s = h.app.snapshot.take().unwrap();
            s.page = data::Results {
                total: 40,
                grid: (0..limit)
                    .map(|i| data::GridRow {
                        cells: vec![
                            format!("0x{i:X}"),
                            "5".into(),
                            "2".into(),
                            "2".into(),
                            "0".into(),
                            "4".into(),
                        ],
                        key: Some(format!("0x{i:X}")),
                        facts: vec![],
                    })
                    .collect(),
                ..Default::default()
            };
            reply
                .send((id, Ok(reader::Loaded::Page(q, Box::new(s)))))
                .unwrap();
            h.app.collect();
            h.frame(vec![]);
        };
        respond(&mut h, 0, 8, "");
        h.click("Next");
        respond(&mut h, 8, 8, "");
        h.app.browse.active.selected = 5;
        h.click("8");
        h.frame(vec![]);
        h.click("16");
        respond(&mut h, 0, 16, "");
        assert_eq!(h.app.browse.active.selected, 13);
        let tree = h.frame(vec![]);
        let (row_id, row) = tree
            .nodes
            .iter()
            .find(|(_, n)| n.label().is_some_and(|s| s.starts_with("Location  0xD ")))
            .unwrap();
        let bounds = row.bounds().unwrap();
        assert!(
            bounds.y1 <= 540. && bounds.y0 > find(&tree, "Go").bounds().unwrap().y1,
            "{bounds:?}"
        );
        assert_ne!(*row_id, tree.focus);
        h.click("16");
        h.frame(vec![]);
        h.click("12");
        respond(&mut h, 12, 12, "");
        assert_eq!(h.app.browse.active.selected, 1);
        h.app.draft = "0x1".into();
        h.click("Find");
        respond(&mut h, 0, 12, "0x1");
        h.click("Back to queue");
        respond(&mut h, 12, 12, "");
        assert_eq!(h.app.browse.active.selected, 1);
        h.app.apply_queue(Filter::All, Sort::Address);
        let (id, _) = jobs.try_recv().unwrap();
        reply.send((id, Err("Interrupted".into()))).unwrap();
        let tree = h.frame(vec![]);
        find(&tree, "13–24 of 40 locations");
        assert_eq!(h.app.request.queue_sort, Sort::Leaf);
        assert_eq!(h.app.request.queue_filter, Filter::MultipleSessions);
        assert_eq!(h.app.browse.active.selected, 1);
    }
    #[test]
    fn search_is_transactional_and_evidence_returns_to_the_selected_page() {
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.synthetic = false;
            let (send, jobs) = mpsc::channel();
            let (reply, receive) = mpsc::channel();
            app.send = send;
            app.receive = receive;
            let s = app.snapshot.as_mut().unwrap();
            s.build = "a".repeat(64);
            s.observations = true;
            app.switch(View::Search);
            let mut h = Harness { ctx, app, scale };
            h.frame(vec![]);
            h.key(Key::F, Modifiers::COMMAND);
            let focused = h.frame(vec![]);
            assert!(focused
                .nodes
                .iter()
                .any(|(id, n)| *id == focused.focus && n.role() == Role::TextInput));
            h.app.draft = "Update".into();
            h.key(Key::Enter, Modifiers::NONE);
            let next = || {
                let (id, Work::Read(q)) = jobs.try_recv().expect("read") else {
                    panic!()
                };
                (id, q)
            };
            let (id, q) = next();
            assert_eq!(q.input, "Update");
            let respond = |h: &mut Harness, id, q: Box<Request>| {
                let mut s = h.app.snapshot.take().unwrap();
                s.page = data::Results {
                    total: 24,
                    grid: (0..8)
                        .map(|i| data::GridRow {
                            cells: vec![
                                format!("Update{i}"),
                                "0x1040".into(),
                                "main".into(),
                                "Known".into(),
                            ],
                            key: Some(format!("{}+0x1040", s.build)),
                            facts: vec![("Origin".into(), "Registry".into())],
                        })
                        .collect(),
                    ..Default::default()
                };
                reply
                    .send((id, Ok(reader::Loaded::Page(q, Box::new(s)))))
                    .unwrap();
                h.app.collect();
                h.frame(vec![]);
            };
            respond(&mut h, id, q);
            h.click("Next");
            let (id, q) = next();
            assert_eq!(q.offset, 8);
            reply.send((id, Err("Failed to read page".into()))).unwrap();
            let tree = h.frame(vec![]);
            find(&tree, "1–8 of 24");
            assert_eq!(h.app.request.offset, 0);
            h.click("Retry request");
            let (id, q) = next();
            respond(&mut h, id, q);
            h.app.browse.active.selected = 2;
            let tree = h.sized_frame(vec![], size);
            let r = find(&tree, "Next").bounds().unwrap();
            assert!(r.x1 <= size.x as f64 && r.y1 <= size.y as f64);
            find(&tree, "9–16 of 24");
            h.app
                .show_evidence("0x1040".into(), data::EvidenceMode::Function);
            let (id, q) = next();
            assert_eq!(q.evidence_mode, data::EvidenceMode::Function);
            assert!(jobs.try_recv().is_err());
            respond(&mut h, id, q);
            h.key(Key::ArrowLeft, Modifiers::ALT);
            let (id, q) = next();
            assert_eq!(q.view, View::Search);
            assert_eq!(q.offset, 8);
            respond(&mut h, id, q);
            assert_eq!(h.app.browse.active.selected, 2);
            h.app.switch(View::Search);
            assert!(jobs.try_recv().is_err());
        }
    }

    #[test]
    fn empty_investigations_never_query_missing_data() {
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
        app.synthetic = false;
        let (send, jobs) = mpsc::channel();
        app.send = send;
        let mut h = Harness {
            ctx,
            app,
            scale: 2.,
        };
        for (report, label) in [
            (ResultReport::Missing, "No investigation report"),
            (
                ResultReport::Invalid("old".into()),
                "Investigation report unavailable",
            ),
        ] {
            h.app.snapshot.as_mut().unwrap().report = report;
            h.app.switch(View::Investigate);
            let tree = h.frame(vec![]);
            find(&tree, label);
            find(&tree, "Search names");
            find(&tree, "Open project setup");
            h.app.switch(View::Evidence);
            let tree = h.frame(vec![]);
            assert!(!tree
                .nodes
                .iter()
                .any(|(_, node)| node.label() == Some("Browse investigations")));
        }
        assert!(jobs.try_recv().is_err());
    }

    #[test]
    fn evidence_uses_only_committed_cursors_and_returns_to_the_directory() {
        use data::EvidenceMode;
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
        app.synthetic = false;
        let (send, jobs) = mpsc::channel();
        let (reply, receive) = mpsc::channel();
        app.send = send;
        app.receive = receive;
        app.switch(View::Evidence);
        let mut h = Harness {
            app,
            ctx,
            scale: 2.,
        };
        let tree = h.frame(vec![]);
        find(&tree, "No observations in this revision");
        assert!(jobs.try_recv().is_err());
        h.app.snapshot.as_mut().unwrap().observations = true;
        h.click("Browse keys");
        let respond = |h: &mut Harness, mode, cursor: Option<&str>| {
            let (id, Work::Read(q)) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(
                q.evidence_mode, mode,
                "cursor {cursor:?} offset {} input {:?}, request {:?}",
                q.offset, q.input, h.app.request.evidence_mode
            );
            assert_eq!(q.cursor.as_deref(), cursor);
            let mut snap = h.app.snapshot.take().unwrap();
            snap.page = data::Results {
                total: 17,
                next: Some("opaque-token".into()),
                grid: vec![data::GridRow {
                    key: Some("demo.value".into()),
                    cells: vec!["demo.value".into(), "17".into()],
                    ..Default::default()
                }],
                ..Default::default()
            };
            reply
                .send((id, Ok(reader::Loaded::Page(q, Box::new(snap)))))
                .unwrap();
            h.app.collect();
            h.frame(vec![]);
        };
        respond(&mut h, EvidenceMode::Browse, None);
        h.app
            .snapshot
            .as_mut()
            .unwrap()
            .page
            .grid
            .push(data::GridRow {
                key: Some("demo.second".into()),
                cells: vec!["demo.second".into(), "2".into()],
                ..Default::default()
            });
        h.frame(vec![]);
        h.click("Evidence key  demo.value   ·   Facts  17");
        assert!(jobs.try_recv().is_err());
        h.frame(vec![]);
        h.key(Key::ArrowDown, Modifiers::NONE);
        assert_eq!(h.app.browse.active.selected, 1);
        h.key(Key::ArrowUp, Modifiers::NONE);
        assert_eq!(h.app.browse.active.selected, 0);
        h.key(Key::Enter, Modifiers::NONE);
        respond(&mut h, EvidenceMode::Key, None);
        h.click("Next");
        let (id, Work::Read(q)) = jobs.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(q.cursor.as_deref(), Some("opaque-token"));
        reply.send((id, Err("Interrupted".into()))).unwrap();
        h.frame(vec![]);
        assert!(h.app.history.is_empty() && h.app.request.cursor.is_none());
        h.click("Retry request");
        respond(&mut h, EvidenceMode::Key, Some("opaque-token"));
        assert_eq!(h.app.history, vec![None]);
        h.click("Previous");
        respond(&mut h, EvidenceMode::Key, None);
        h.key(Key::ArrowLeft, Modifiers::ALT);
        respond(&mut h, EvidenceMode::Browse, None);
        assert!(h.app.history.is_empty());
    }

    #[test]
    fn refresh_preserves_independent_project_and_does_not_repeat_a_helper() {
        let dir = tempfile::tempdir().unwrap();
        let (root, report) = crate::fixture::fixture(dir.path(), 0);
        let ctx = Context::default();
        let mut app = Desktop::new(&ctx, Launch::Path(root), false, None, false);
        settle(&mut app);
        app.switch(View::Check);
        app.request.input = "not-a-real-game.exe".into();
        app.snapshot.as_mut().unwrap().page.headline = "Previous result".into();
        app.revalidate();
        settle(&mut app);
        assert_eq!(app.request.view, View::Check);
        assert_eq!(
            app.snapshot.as_ref().unwrap().page.headline,
            "Previous result"
        );
        let entry = std::fs::read_to_string(&report.entry).unwrap();
        std::fs::write(&report.entry, format!("<!-- republished -->\n{entry}")).unwrap();
        app.revalidate();
        settle(&mut app);
        assert_eq!(app.request.view, View::Overview);
        std::fs::remove_file(report.entry).unwrap();
        app.revalidate();
        settle(&mut app);
        assert_eq!(app.request.view, View::Overview);
        assert!(app.request.input.is_empty());
        assert_eq!(app.snapshot.as_ref().unwrap().report, ResultReport::Missing);
    }

    #[test]
    fn cancelling_a_new_check_discards_previous_and_late_results() {
        for key in [Key::Escape, Key::O] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Example(false), false, None, false);
            let (send, jobs) = mpsc::channel();
            let (replies, receive) = mpsc::channel();
            app.send = send;
            app.receive = receive;
            app.request = Request::open("Illustration".into());
            app.snapshot = Some(crate::demo::overview());
            mock_profile(&mut app);
            app.switch(View::Check);
            app.request.input = "A/Sample.exe".into();
            app.draft = app.request.input.clone();
            app.snapshot.as_mut().unwrap().page.headline = "Success for A".into();
            let mut h = Harness {
                app,
                ctx,
                scale: 1.,
            };
            h.frame(vec![]);
            find(&h.frame(vec![]), "Success for A");
            h.app.draft = "B/Sample.exe".into();
            h.click("Check Example");
            let (id, Work::Read(q)) = jobs.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(q.input, "B/Sample.exe");
            assert!(h.app.pending);
            if key == Key::O {
                h.key(
                    key,
                    Modifiers {
                        ctrl: true,
                        command: true,
                        ..Default::default()
                    },
                );
                assert!(h.app.open_dialog);
                h.frame(vec![]);
                h.key(Key::Escape, Modifiers::NONE);
            } else {
                h.key(key, Modifiers::NONE);
            }
            assert!(!h.app.pending && !h.app.open_dialog);
            let mut late = crate::demo::overview();
            late.page.headline = "Late success for B".into();
            replies
                .send((id, Ok(reader::Loaded::Page(q, Box::new(late)))))
                .unwrap();
            let tree = h.frame(vec![]);
            assert!(h.app.snapshot.as_ref().unwrap().page.headline.is_empty());
            assert!(!tree
                .nodes
                .iter()
                .any(|(_, n)| matches!(n.value(), Some("Success for A" | "Late success for B"))));
            find(
                &tree,
                "Request cancelled. Submit again to read the latest results.",
            );
        }
    }

    #[test]
    fn visible_controls_status_and_compact_check_at_both_window_sizes() {
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let dir = tempfile::tempdir().unwrap();
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.patch = Some(crate::patch::Patch::new(&ctx, dir.path().to_owned()));
            mock_profile(&mut app);
            app.switch(View::Check);
            app.draft = format!("{}Sample.exe", "long path/".repeat(50));
            app.request.input = app.draft.clone();
            let page = &mut app.snapshot.as_mut().unwrap().page;
            page.headline = "Sample build matches".into();
            page.note = "The simulation does not establish live compatibility.".into();
            page.rows = vec![
                ("Indexed sources".into(), "1".into()),
                ("Sample.exe SHA-256".into(), "a".repeat(64)),
                ("Project revision".into(), "b".repeat(64)),
                (
                    "Synthetic ledger replay".into(),
                    "Passed in simulation. No game was launched.".into(),
                ),
            ];
            let mut h = Harness { ctx, app, scale };
            h.sized_frame(vec![], size);
            let tree = h.sized_frame(vec![], size);
            for label in [
                "Check Example",
                "Sample.exe",
                "Sample build matches",
                "Offline workspace",
                "No live session",
                "Indexed sources",
            ] {
                let r = find(&tree, label).bounds().unwrap();
                assert!(
                    r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                    "{label} clipped {r:?} in {size:?}"
                );
            }
            let input = tree
                .nodes
                .iter()
                .map(|(_, n)| n)
                .find(|n| n.role() == Role::TextInput)
                .unwrap()
                .bounds()
                .unwrap();
            let right = if cfg!(windows) {
                let browse = find(&tree, "Browse…").bounds().unwrap();
                assert!(
                    input.x1 - input.x0 > size.x as f64 - 460. && input.x1 < browse.x0,
                    "narrow or overlapping path {input:?} {browse:?}"
                );
                browse.x1
            } else {
                input.x1
            };
            assert!(
                right - input.x0 > size.x as f64 - 360. && right <= size.x as f64,
                "narrow path row {input:?} ending at {right}"
            );
            find(&tree, "Synthetic ledger replay");
            find(&tree, "Hashes and project revision");
            assert!(!tree.nodes.iter().any(|(_, n)| matches!(
                n.label(),
                Some("Patch example" | "Library example" | "Show details")
            )));
            if size.x > 1000. {
                let r = find(&tree, "Assistant setup").bounds().unwrap();
                assert!(r.y1 < find(&tree, "Offline workspace").bounds().unwrap().y0);
                assert!(
                    find(&tree, "Hashes and project revision")
                        .bounds()
                        .unwrap()
                        .y1
                        <= size.y as f64
                );
            }
            h.app.error = Some("Inputs do not match".into());
            let failed = h.sized_frame(vec![], size);
            find(&failed, "Check incomplete");
            assert!(!failed
                .nodes
                .iter()
                .any(|(_, n)| n.value() == Some("Sample build matches")));
            let style = h.ctx.style();
            assert_ne!(style.visuals.text_edit_bg_color(), Color32::WHITE);
            assert!(style.visuals.widgets.inactive.bg_stroke.width >= 1.);
            assert!(
                style.visuals.selection.stroke.width
                    > style.visuals.widgets.inactive.bg_stroke.width
            );
        }
    }

    #[test]
    fn mcp_quick_look_preserves_investigation_until_setup_is_requested() {
        use sledgehammer_discover::activity::{now_ms, Client, Session};
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.synthetic = false;
            app.request.view = View::Investigate;
            app.request.offset = data::LIMIT * 2;
            app.request.cursor = Some("preserve".into());
            app.investigation.page = "31".into();
            app.investigation.resume = 3;
            app.draft = "0xABC".into();
            app.snapshot.as_mut().unwrap().overview.locations = 500;
            app.pending = true;
            app.reading_page = true;
            let serial = app.serial;
            let mut h = Harness { app, ctx, scale };
            let sessions = (0..12)
                .map(|i| Session {
                    id: format!("{i:016x}"),
                    client: Client::Claude,
                    updated_ms: now_ms(),
                    closed: false,
                    active: None,
                    recent: vec![],
                })
                .collect::<Vec<_>>();
            h.app.monitor.simulate(sessions.clone());
            let click = |h: &mut Harness, label: &str| {
                let tree = h.sized_frame(vec![], size);
                let r = tree
                    .nodes
                    .iter()
                    .map(|(_, n)| n)
                    .filter(|n| n.label() == Some(label))
                    .filter_map(|n| n.bounds())
                    .find(|r| label != "Assistant setup" || r.x0 > 225.)
                    .unwrap_or_else(|| panic!("missing {label}"));
                assert!(
                    r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                    "{label} clipped {r:?}"
                );
                let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
                for pressed in [true, false] {
                    h.sized_frame(
                        vec![
                            Event::PointerMoved(pos),
                            Event::PointerButton {
                                pos,
                                pressed,
                                button: egui::PointerButton::Primary,
                                modifiers: Modifiers::NONE,
                            },
                        ],
                        size,
                    );
                }
            };
            h.sized_frame(vec![], size);
            click(&mut h, "MCP   ·   Idle sessions");
            h.sized_frame(vec![], size);
            let tree = h.sized_frame(vec![], size);
            find(&tree, "MCP activity");
            find(&tree, "Close");
            assert!(tree
                .nodes
                .iter()
                .any(|(_, n)| n.value() == Some("LedgerLab.exe")
                    && n.bounds().is_some_and(|r| r.x0 > 225.)));
            let labels = |t: &TreeUpdate| {
                t.nodes
                    .iter()
                    .filter_map(|(_, n)| n.value())
                    .filter(|v| v.starts_with('#'))
                    .map(str::to_owned)
                    .collect::<std::collections::BTreeSet<_>>()
            };
            find(&tree, "12 idle sessions");
            assert!(labels(&tree).is_empty());
            let mut sessions = sessions;
            for session in &mut sessions[..2] {
                session
                    .recent
                    .push(sledgehammer_discover::activity::Completion {
                        tool: sledgehammer_discover::activity::Tool::Research,
                        outcome: sledgehammer_discover::activity::Outcome::Succeeded,
                        finished_ms: session.updated_ms,
                        elapsed_ms: 1,
                    });
            }
            h.app.monitor.simulate(sessions.clone());
            let ids = labels(&h.sized_frame(vec![], size));
            assert_eq!(ids.len(), 2);
            h.app.monitor.simulate(sessions.into_iter().rev().collect());
            let next = h.sized_frame(vec![], size);
            assert_eq!(ids, labels(&next));
            for key in [Key::O, Key::F5, Key::Escape] {
                h.sized_frame(
                    vec![Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: if key == Key::O {
                            Modifiers::COMMAND
                        } else {
                            Modifiers::NONE
                        },
                    }],
                    size,
                );
                assert!(!h.app.open_dialog);
                assert_eq!(h.app.monitor.preview, key != Key::Escape);
            }
            assert!(h.app.pending);
            assert_eq!(h.app.serial, serial);
            assert_eq!(h.app.request.view, View::Investigate);
            assert_eq!(h.app.request.offset, 2 * data::LIMIT);
            assert_eq!(h.app.request.cursor.as_deref(), Some("preserve"));
            assert_eq!(h.app.investigation.page, "31");
            assert_eq!(h.app.investigation.resume, 3);
            assert_eq!(h.app.draft, "0xABC");
            h.app.pending = false;
            h.sized_frame(vec![], size);
            click(&mut h, "MCP   ·   Idle sessions");
            h.sized_frame(vec![], size);
            click(&mut h, "Close");
            assert!(!h.app.monitor.preview);
            assert_eq!(h.app.serial, serial);
            h.sized_frame(vec![], size);
            click(&mut h, "MCP   ·   Idle sessions");
            h.sized_frame(vec![], size);
            click(&mut h, "Assistant setup");
            assert!(!h.app.monitor.preview);
            assert_eq!(h.app.request.view, View::Assistant);
            h.app.monitor.simulate_change();
            h.sized_frame(vec![], size);
            click(&mut h, "MCP   ·   Reload project");
            find(&h.sized_frame(vec![], size), "MCP activity");
            assert!(h.app.monitor.preview);
        }
    }

    #[test]
    fn activity_updates_keep_client_drafts_and_hide_session_identifiers() {
        use sledgehammer_discover::activity::{Call, Client, Completion, Outcome, Session, Tool};
        for (scale, size) in [(1., egui::vec2(1120., 760.)), (2., egui::vec2(840., 540.))] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let mut app = Desktop::new(&ctx, Launch::Overview, false, None, true);
            app.synthetic = false;
            app.switch(View::Assistant);
            app.draft = "claude".into();
            let serial = app.serial;
            let mut h = Harness { app, ctx, scale };
            h.sized_frame(vec![], size);
            let now = sledgehammer_discover::activity::now_ms();
            let mut session = Session {
                id: "private-session-id".into(),
                client: Client::Claude,
                updated_ms: now,
                closed: false,
                active: Some(Call {
                    tool: Tool::Research,
                    started_ms: now,
                }),
                recent: vec![Completion {
                    tool: Tool::ExplainEvidence,
                    outcome: Outcome::Refused,
                    finished_ms: now,
                    elapsed_ms: 123,
                }],
            };
            let mut other = session.clone();
            other.client = Client::LocalCheck;
            other.active = None;
            other.closed = true;
            other.recent[0].outcome = Outcome::Succeeded;
            h.app.monitor.simulate(vec![session.clone(), other]);
            let tree = h.sized_frame(vec![], size);
            for label in [
                "Antigravity",
                "Show tool activity in Desktop",
                "Preview configuration",
                "Run local check",
                "MCP   ·   Tool running",
            ] {
                let r = find(&tree, label).bounds().unwrap();
                assert!(
                    r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                    "{label} clipped {r:?}"
                );
            }
            find(&tree, "Refused");
            find(&tree, "Succeeded");
            find(&tree, "Local check");
            assert!(!tree.nodes.iter().any(|(_, n)| [n.label(), n.value()]
                .into_iter()
                .flatten()
                .any(|text| text.contains("private-session-id"))));
            session.active = None;
            h.app.monitor.simulate(vec![session]);
            find(&h.sized_frame(vec![], size), "MCP   ·   Idle session");
            h.app.monitor.simulate(vec![]);
            find(
                &h.sized_frame(vec![], size),
                "MCP   ·   Waiting for activity",
            );
            assert_eq!(h.app.draft, "claude");
            assert_eq!(h.app.serial, serial);
            assert!(!h.app.options.desktop_activity && !h.app.pending);
            assert_eq!(h.app.request.view, View::Assistant);
            h.app.request.input = "claude".into();
            let page = &mut h.app.snapshot.as_mut().unwrap().page;
            page.headline = "Old success".into();
            page.rows = vec![("Configuration".into(), "old snippet".into())];
            find(&h.sized_frame(vec![], size), "Copy configuration");
            h.app.monitor.simulate_change();
            for input in ["claude", "local-check"] {
                h.app.request.input = input.into();
                let changed = h.sized_frame(vec![], size);
                find(&changed, "Reload project");
                assert!(!changed.nodes.iter().any(|(_, n)| [n.label(), n.value()]
                    .into_iter()
                    .flatten()
                    .any(|text| matches!(text, "Copy configuration" | "Old success"))));
            }
        }
    }

    #[test]
    fn home_three_guided_entry_points_fit_small_windows() {
        for scale in [1., 2.] {
            let ctx = Context::default();
            ctx.enable_accesskit();
            let app = Desktop::new(&ctx, Launch::Home, false, None, true);
            let mut h = Harness { ctx, app, scale };
            h.app.cards = Some(vec![fixture_card("Example", serde_json::json!({}))]);
            h.frame(vec![]);
            let tree = h.frame(vec![]);
            for label in [
                "Start a project",
                "Continue a question",
                "Check a game update",
            ] {
                let r = find(&tree, label).bounds().unwrap();
                assert!(
                    r.x0 >= 225. && r.x1 <= 840. && r.y0 >= 0. && r.y1 <= 540.,
                    "{label} clipped {r:?}"
                );
            }
        }
    }

    #[test]
    fn guided_mode_steps_goals_board_evidence_roundtrip_and_approval_invariants() {
        use sledgehammer_discover::goals::{
            EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate, GoalStatus,
        };
        use sledgehammer_scan::TargetKind;
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Path(root.clone()), false, None, false);
        settle(&mut app);

        // Projects default to Guided Mode (Step 2 Analyze when no goals.json yet).
        assert!(!app.advanced_inspector);
        assert_eq!(app.guided.step, goals::GuidedStep::Analyze);
        assert!(app.snapshot.as_ref().unwrap().goals.is_none());

        // Intercept subsequent reader jobs so clicking Inspect in Evidence stays deterministic.
        let (send, jobs) = mpsc::channel();
        let (replies, receive) = mpsc::channel();
        app.send = send;
        app.receive = receive;

        // Verify honest low-disk-coverage notice surfaces on Step 2 Analyze.
        {
            let ov = &mut app.snapshot.as_mut().unwrap().overview;
            ov.low_disk_coverage = true;
            ov.disk_coverage_notice =
                Some("Minimal code decoded on disk; consider an opt-in in-memory harvest.".into());
        }
        let mut h = Harness {
            ctx,
            app,
            scale: 1.,
        };
        let size = egui::vec2(1200., 1700.);
        let click_sized = |h: &mut Harness, label: &str| {
            let tree = h.sized_frame(vec![], size);
            let r = find(&tree, label).bounds().unwrap();
            assert!(
                r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                "{label} outside viewport {r:?}"
            );
            let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
            for pressed in [true, false] {
                h.sized_frame(
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Primary,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    size,
                );
            }
        };

        // Compact 840x540 check: Guided rail & top-right Advanced Inspector toggle fit cleanly.
        h.frame(vec![]);
        let compact = h.frame(vec![]);
        for label in [
            "1. Pick Game",
            "2. Analyze",
            "3. Goals Board",
            "4. Export & Sync",
            "Advanced Inspector",
        ] {
            let r = find(&compact, label).bounds().unwrap();
            assert!(
                r.x0 >= 0. && r.x1 <= 840. && r.y0 >= 0. && r.y1 <= 540.,
                "{label} clipped {r:?}"
            );
        }

        h.sized_frame(vec![], size);
        let analyze = h.sized_frame(vec![], size);
        find(&analyze, "Low readable code coverage on disk");

        // Advance to Step 3 Goals Board -> initializes private goals.json on disk.
        click_sized(&mut h, "Continue to Goals Board ->");
        assert_eq!(h.app.guided.step, goals::GuidedStep::Goals);
        assert!(root.join("goals.json").is_file());
        h.sized_frame(vec![], size);
        let board = h.sized_frame(vec![], size);
        find(&board, "+ Core Framework");
        find(&board, "+ Add Custom Goal");

        // Add Starter Pack (+ Core Framework) and verify it persists.
        click_sized(&mut h, "+ Core Framework");
        h.sized_frame(vec![], size);
        let cat = h.app.snapshot.as_ref().unwrap().goals.as_ref().unwrap();
        assert!(cat.get("core.frame_tick").is_some());

        // Add a custom plain-English goal through the form.
        click_sized(&mut h, "+ Add Custom Goal");
        h.app.guided.custom_title = "Add 5000 gold".into();
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Save custom goal");
        h.sized_frame(vec![], size);
        assert!(h
            .app
            .snapshot
            .as_ref()
            .unwrap()
            .goals
            .as_ref()
            .unwrap()
            .goals
            .iter()
            .any(|g| g.title == "Add 5000 gold"));

        // Attach a candidate + canonical function citation to core.frame_tick, then click Inspect in Evidence.
        {
            let snap = h.app.snapshot.as_mut().unwrap();
            snap.observations = true;
            let build = snap.build.clone();
            let cat = snap.goals.as_mut().unwrap();
            cat.propose_lead(
                "core.frame_tick",
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(0x1040),
                    fn_rva: None,
                    signatures: Vec::new(),
                    contract: None,
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: None,
                    verification_errors: Vec::new(),
                    counterevidence: None,
                },
                vec![EvidenceItem {
                    id: "ev-1".into(),
                    kind: EvidenceKind::StaticAnchor,
                    stance: EvidenceStance::Supporting,
                    summary: "Direct render caller".into(),
                    source_ref: "fn:0x00001040".into(),
                    build,
                    project_revision: None,
                    target_value: Some(0x1040),
                    stale: false,
                    attested_by: Some(
                        sledgehammer_discover::attest::Attestation::agent("test-agent").unwrap(),
                    ),
                }],
            )
            .unwrap();
        }
        h.app.guided.selected_goal = Some("core.frame_tick".into());
        h.sized_frame(vec![], size);
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Inspect 0x1040 in Evidence");
        assert!(h.app.advanced_inspector);
        assert_eq!(h.app.request.view, View::Evidence);
        assert_eq!(h.app.guided.return_goal.as_deref(), Some("core.frame_tick"));
        let (id, Work::Read(q)) = jobs.try_recv().expect("evidence function query") else {
            panic!()
        };
        assert_eq!(q.evidence_mode, data::EvidenceMode::Function);
        assert_eq!(q.input, "0x1040");
        let snap = h.app.snapshot.take().unwrap();
        replies
            .send((id, Ok(reader::Loaded::Page(q, Box::new(snap)))))
            .unwrap();
        h.app.collect();
        h.sized_frame(vec![], size);
        let ev = h.sized_frame(vec![], size);
        find(&ev, "<- Back to goal core.frame_tick");
        find(&ev, "Guided Mode");

        // Return straight back to the same goal in Guided Mode.
        click_sized(&mut h, "<- Back to goal core.frame_tick");
        assert!(!h.app.advanced_inspector);
        assert_eq!(h.app.guided.step, goals::GuidedStep::Goals);
        assert_eq!(
            h.app.guided.selected_goal.as_deref(),
            Some("core.frame_tick")
        );
        assert!(h.app.guided.return_goal.is_none());

        // Hold the goal and verify Approve stays disabled until explicit hold acknowledgement.
        h.app.guided.hold_reason = "Waiting for live frame check".into();
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Hold goal");
        assert_eq!(
            h.app
                .snapshot
                .as_ref()
                .unwrap()
                .goals
                .as_ref()
                .unwrap()
                .get("core.frame_tick")
                .unwrap()
                .status,
            GoalStatus::Held
        );
        h.app.guided.exe_input = tmp.path().join("source/sample.exe").display().to_string();
        h.app.guided.approve_reason = "Reviewed manually".into();
        h.app.guided.acknowledge_hold = false;
        h.sized_frame(vec![], size);
        let held_tree = h.sized_frame(vec![], size);
        assert!(find(&held_tree, "Approve goal").is_disabled());

        // Step 4 Export & Sync shows Held tombstones in read-only preview.
        click_sized(&mut h, "Next: Export & Sync ->");
        assert_eq!(h.app.guided.step, goals::GuidedStep::Export);
        let export_tree = h.sized_frame(vec![], size);
        find(&export_tree, "HELD TOMBSTONES");
        find(&export_tree, "Approved bindings");

        // Toggle Advanced Inspector -> Guided Mode via the top-right header control.
        click_sized(&mut h, "Advanced Inspector");
        assert!(h.app.advanced_inspector);
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Guided Mode");
        assert!(!h.app.advanced_inspector);
    }

    #[test]
    fn guided_ai_bar_modes_redact_toggle_live_controls_and_batch_approve_verified() {
        use sledgehammer_discover::{
            goals::{EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate, GoalStatus},
            naming::file_sha256,
        };
        use sledgehammer_scan::{BytePattern, PeImage, Signature, TargetKind};
        use std::sync::{Arc, Mutex};

        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let exe_path = tmp.path().join("source/sample.exe");
        let exe_bytes = std::fs::read(&exe_path).unwrap();
        let build = file_sha256(&exe_bytes);
        let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
        let sample = sledgehammer_scan::testing::sample_game(0, false, false);
        let fn_rva = sample.expected[0].1;
        let fn_bytes = img.read(sledgehammer_scan::Rva(fn_rva), 16).unwrap();
        let pat_str = fn_bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let pattern = BytePattern::parse(&pat_str).unwrap();

        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Path(root.clone()), false, None, false);
        settle(&mut app);

        let sent: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sent_log = sent.clone();
        app.guided.ai.set_transport(Box::new(move |_pipe, req| {
            let cmd = req["cmd"].as_str().unwrap_or_default().to_owned();
            sent_log.lock().unwrap().push(cmd.clone());
            Ok(match cmd.as_str() {
                "status" => serde_json::json!({ "ok": true, "exe_sha256": "deadbeef00112233" }),
                _ => serde_json::json!({ "ok": true }),
            })
        }));

        let mut h = Harness {
            ctx,
            app,
            scale: 1.,
        };
        let size = egui::vec2(1200., 1600.);
        let click_sized = |h: &mut Harness, label: &str| {
            let tree = h.sized_frame(vec![], size);
            let r = find(&tree, label).bounds().unwrap();
            assert!(
                r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                "{label} outside viewport {r:?}"
            );
            let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
            for pressed in [true, false] {
                h.sized_frame(
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Primary,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    size,
                );
            }
        };

        // Enter Step 3 Goals Board (initializes goals.json).
        click_sized(&mut h, "Continue to Goals Board ->");
        h.sized_frame(vec![], size);
        let board = h.sized_frame(vec![], size);
        for label in [
            "AI Assistant",
            "Offline Discovery",
            "Local Names ON",
            "Copy CLI Prompt",
            "MCP & Live Mode",
            "Dismiss notice",
        ] {
            find(&board, label);
        }

        // Toggle Redact ON and verify privacy state updates cleanly.
        click_sized(&mut h, "Local Names ON");
        assert!(h.app.guided.ai.redact);
        let redacted = h.sized_frame(vec![], size);
        find(&redacted, "Redact ON");

        // Open MCP & Live Mode drawer, switch to Live Guided Session, and test distinct Pause vs End controls.
        h.sized_frame(vec![], size);
        click_sized(&mut h, "MCP & Live Mode");
        assert!(h.app.guided.ai.show_mcp_panel, "MCP panel should open");
        h.sized_frame(vec![], size);
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Live Guided Session (opt-in)");
        assert_eq!(h.app.guided.ai.mode, ai_bar::AiMode::LiveGuided);
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Pause Input");
        assert_eq!(h.app.guided.ai.live_status, ai_bar::LiveStatus::InputPaused);
        assert_eq!(h.app.guided.ai.mode, ai_bar::AiMode::LiveGuided);

        // End Session requires two-step confirmation before sending `end`.
        click_sized(&mut h, "End Session");
        assert!(h.app.guided.ai.confirm_end_session);
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Confirm End Session");
        assert_eq!(
            h.app.guided.ai.live_status,
            ai_bar::LiveStatus::SessionEnded
        );
        assert_eq!(h.app.guided.ai.mode, ai_bar::AiMode::Offline);
        assert_eq!(*sent.lock().unwrap(), vec!["play_stop", "end"]);

        // Safe Batch Approve Verified: 1 verified Lead + 1 Held goal + 1 Pending goal -> only the verified Lead approves!
        let (fn_goal_id, held_goal_id, pending_goal_id) = {
            let snap = h.app.snapshot.as_mut().unwrap();
            let cat = snap.goals.as_mut().unwrap();
            let fn_id = cat
                .goals
                .iter()
                .find(|g| g.kind == TargetKind::Function)
                .expect("function goal")
                .id
                .clone();
            let others: Vec<String> = cat
                .goals
                .iter()
                .filter(|g| g.id != fn_id)
                .map(|g| g.id.clone())
                .collect();
            let held_id = others[0].clone();
            let pending_id = others[1].clone();
            cat.propose_lead(
                &fn_id,
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(fn_rva),
                    fn_rva: None,
                    signatures: vec![Signature::Pattern {
                        pattern,
                        offset: 0,
                        rip: None,
                    }],
                    contract: None,
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: None,
                    verification_errors: Vec::new(),
                    counterevidence: None,
                },
                vec![EvidenceItem {
                    id: "ev-batch".into(),
                    kind: EvidenceKind::StaticAnchor,
                    stance: EvidenceStance::Supporting,
                    summary: "Unique fixture prologue pattern".into(),
                    source_ref: format!("fn:0x{fn_rva:08X}"),
                    build: build.clone(),
                    project_revision: None,
                    target_value: Some(fn_rva),
                    stale: false,
                    attested_by: Some(
                        sledgehammer_discover::attest::Attestation::agent("test-agent").unwrap(),
                    ),
                }],
            )
            .unwrap();
            let ver = cat.verify_goal(&fn_id, &img, &build).unwrap();
            assert!(
                ver.ok,
                "fixture pattern should verify uniquely: {:?}",
                ver.errors
            );
            cat.hold_goal(&held_id, "Intentionally held").unwrap();
            (fn_id, held_id, pending_id)
        };
        h.app.guided.exe_input = exe_path.display().to_string();
        h.app.guided.batch_approve_reason = "Verified on fixture build".into();
        h.sized_frame(vec![], size);
        let ready_tree = h.sized_frame(vec![], size);
        find(&ready_tree, "1 verified goal(s) ready to approve");
        click_sized(&mut h, "Approve 1 Verified");
        for _ in 0..500 {
            h.sized_frame(vec![], size);
            if !h.app.guided.is_busy() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            !h.app.guided.is_busy(),
            "batch approve task did not finish in time"
        );
        let cat = h.app.snapshot.as_ref().unwrap().goals.as_ref().unwrap();
        assert_eq!(cat.get(&fn_goal_id).unwrap().status, GoalStatus::Approved);
        assert_eq!(cat.get(&held_goal_id).unwrap().status, GoalStatus::Held);
        assert_eq!(
            cat.get(&pending_goal_id).unwrap().status,
            GoalStatus::Pending
        );
    }

    #[test]
    fn guided_auto_sig_repair_and_step4_portable_export_bundle() {
        use sledgehammer_discover::{
            goals::{EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate, GoalStatus},
            naming::file_sha256,
        };
        use sledgehammer_scan::{package::Package, AnchorTable, TargetKind};

        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let exe_path = tmp.path().join("source/sample.exe");
        let exe_bytes = std::fs::read(&exe_path).unwrap();
        let build = file_sha256(&exe_bytes);
        let sample = sledgehammer_scan::testing::sample_game(0, false, false);
        let fn_rva_1 = sample.expected[0].1;
        let fn_rva_2 = sample.expected[1].1;

        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Path(root.clone()), false, None, false);
        settle(&mut app);

        let mut h = Harness {
            ctx,
            app,
            scale: 1.,
        };
        let size = egui::vec2(1200., 1800.);
        let click_sized = |h: &mut Harness, label: &str| {
            let tree = h.sized_frame(vec![], size);
            let r = find(&tree, label).bounds().unwrap();
            assert!(
                r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                "{label} outside viewport {r:?}"
            );
            let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
            for pressed in [true, false] {
                h.sized_frame(
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Primary,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    size,
                );
            }
        };
        let settle_guided = |h: &mut Harness| {
            for _ in 0..500 {
                h.sized_frame(vec![], size);
                if !h.app.guided.is_busy() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("guided background task did not finish in time");
        };

        // Enter Step 3 Goals Board and confirm ASCII `(on)` pill (no missing-font checkmark).
        click_sized(&mut h, "Continue to Goals Board ->");
        let board_tree = h.sized_frame(vec![], size);
        find(&board_tree, "Jackpot Scan (on)");
        assert!(
            !board_tree.nodes.iter().any(|(_, n)| n
                .label()
                .is_some_and(|l| l.contains('✓') || l.contains('⏸'))),
            "Desktop UI must use ASCII glyphs instead of missing-font ✓/⏸"
        );

        // Attach two unverified 0-signature Function Leads + hold the 3rd goal.
        let (fn_id_1, fn_id_2, held_id) = {
            let snap = h.app.snapshot.as_mut().unwrap();
            let cat = snap.goals.as_mut().unwrap();
            let fn_ids: Vec<String> = cat
                .goals
                .iter()
                .filter(|g| g.kind == TargetKind::Function)
                .map(|g| g.id.clone())
                .collect();
            let other_id = cat
                .goals
                .iter()
                .find(|g| !fn_ids.contains(&g.id))
                .expect("data goal")
                .id
                .clone();
            for (gid, rva) in [(&fn_ids[0], fn_rva_1), (&fn_ids[1], fn_rva_2)] {
                cat.propose_lead(
                    gid,
                    GoalCandidate {
                        kind: TargetKind::Function,
                        rva: Some(rva),
                        fn_rva: None,
                        signatures: Vec::new(),
                        contract: None,
                        field_spec: None,
                        icf_shared: false,
                        hook_mechanism: None,
                        verified_build: None,
                        verification_errors: Vec::new(),
                        counterevidence: None,
                    },
                    vec![EvidenceItem {
                        id: format!("ev-{gid}"),
                        kind: EvidenceKind::StaticAnchor,
                        stance: EvidenceStance::Supporting,
                        summary: "Offline agent lead without signatures yet".into(),
                        source_ref: format!("fn:0x{rva:08X}"),
                        build: build.clone(),
                        project_revision: None,
                        target_value: Some(rva),
                        stale: false,
                        attested_by: Some(
                            sledgehammer_discover::attest::Attestation::agent("test-agent")
                                .unwrap(),
                        ),
                    }],
                )
                .unwrap();
            }
            cat.hold_goal(&other_id, "Waiting on live check").unwrap();
            sledgehammer_discover::goals::save_to_project(&root, cat).unwrap();
            (fn_ids[0].clone(), fn_ids[1].clone(), other_id)
        };

        h.app.guided.select_goal(fn_id_1.clone());
        h.app.guided.exe_input = exe_path.display().to_string();
        h.sized_frame(vec![], size);

        // 1. Single-goal `Auto-generate & verify signature` runs asynchronously and verifies fn_id_1.
        click_sized(&mut h, "Auto-generate & verify signature");
        settle_guided(&mut h);
        {
            let cat = h.app.snapshot.as_ref().unwrap().goals.as_ref().unwrap();
            let g1 = cat.get(&fn_id_1).unwrap();
            assert!(!g1.candidate.as_ref().unwrap().signatures.is_empty());
            assert!(cat.assess(g1).locator_verified_on_build);
        }

        // 2. Batch `Auto-sig & verify 1 Lead(s)` runs asynchronously and verifies fn_id_2.
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Auto-sig & verify 1 Lead(s)");
        settle_guided(&mut h);
        {
            let cat = h.app.snapshot.as_ref().unwrap().goals.as_ref().unwrap();
            assert!(
                cat.assess(cat.get(&fn_id_2).unwrap())
                    .locator_verified_on_build
            );
        }

        // 3. Batch approve both verified goals, then advance to Step 4 Export & Sync.
        h.app.guided.batch_approve_reason = "Verified via auto-sig".into();
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Approve 2 Verified");
        settle_guided(&mut h);
        {
            let cat = h.app.snapshot.as_ref().unwrap().goals.as_ref().unwrap();
            assert_eq!(cat.get(&fn_id_1).unwrap().status, GoalStatus::Approved);
            assert_eq!(cat.get(&fn_id_2).unwrap().status, GoalStatus::Approved);
            assert_eq!(cat.get(&held_id).unwrap().status, GoalStatus::Held);
        }

        click_sized(&mut h, "Next: Export & Sync ->");
        let step4_tree = h.sized_frame(vec![], size);
        // Default library namespace prefers the EXE stem (`sample`) over folder name (`project`).
        assert_eq!(h.app.guided.export_library, "sample");
        let export_out = tmp.path().join("desktop-bundle");
        h.app.guided.export_out_dir = export_out.display().to_string();
        h.app.guided.export_library = "desktop.sample".into();
        h.app.guided.export_sdk_rs = true;
        h.app.guided.export_sdk_h = true;
        assert!(
            !step4_tree.nodes.iter().any(|(_, n)| n
                .label()
                .is_some_and(|l| l.contains('✓') || l.contains('⏸'))),
            "Step 4 must not emit missing-font ✓/⏸ glyphs"
        );

        click_sized(&mut h, "Export Portable Bundle");
        settle_guided(&mut h);
        let done_tree = h.sized_frame(vec![], size);
        find(&done_tree, "Open Export Folder");
        find(&done_tree, "Open dist/package/");
        find(&done_tree, "Open dev/");
        find(&done_tree, "DISTRIBUTABLE (SAFE TO SHIP)");
        find(&done_tree, "PRIVATE DEVELOPER FILES (KEEP PRIVATE)");

        // Verify emitted package opens cleanly via `sledgehammer-scan::package::Package::open`.
        let manifest_bytes = std::fs::read(export_out.join("dist/package/manifest.json")).unwrap();
        let table_bytes = std::fs::read(export_out.join("dist/package/table.shrt")).unwrap();
        let pkg = Package::open(&manifest_bytes, &table_bytes, "desktop.sample", &build).unwrap();
        assert_eq!(pkg.manifest().symbols.len(), 3);
        let anchors: AnchorTable =
            serde_json::from_slice(&std::fs::read(export_out.join("dev/anchors.json")).unwrap())
                .unwrap();
        anchors.validate().unwrap();
        assert!(export_out.join("dev/summary.md").is_file());
        assert!(export_out.join("dev/sdk.rs").is_file());
        assert!(export_out.join("dev/sdk.h").is_file());
    }

    #[test]
    fn guided_step4_framework_sync_previews_and_commits_to_new_branch() {
        use serde_json::json;
        use sledgehammer_discover::{
            goals::{
                open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
                GoalCandidate,
            },
            goals_ops::synthesize_candidate_signatures,
            naming::file_sha256,
        };
        use sledgehammer_scan::{PeImage, TargetKind};

        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let exe_path = tmp.path().join("source/sample.exe");
        let exe_bytes = std::fs::read(&exe_path).unwrap();
        let build = file_sha256(&exe_bytes);
        let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
        let sample = sledgehammer_scan::testing::sample_game(0, false, false);
        let fn_rva = sample.expected[0].1;
        let sigs = synthesize_candidate_signatures(
            &img,
            None,
            TargetKind::Function,
            fn_rva,
            None,
            &[],
            &[],
        )
        .unwrap();

        let (mut cat, _) = open_or_init_project(&root).unwrap();
        let g = cat
            .add_custom_goal(
                Some("core.ui_sync_fn"),
                "UI Sync Function",
                "Verified function for Step 4 sync UI test",
                Some("cap.core"),
                Some(TargetKind::Function),
            )
            .unwrap();
        let gid = g.id.clone();
        cat.propose_lead(
            &gid,
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: sigs,
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: None,
            },
            vec![EvidenceItem {
                id: "ev-ui-sync".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "UI sync test anchor".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
                attested_by: Some(
                    sledgehammer_discover::attest::Attestation::agent("test-agent").unwrap(),
                ),
            }],
        )
        .unwrap();
        cat.verify_goal(&gid, &img, &build).unwrap();
        cat.approve_goal(&gid, "Verified for UI sync", false, &img, &build)
            .unwrap();
        save_to_project(&root, &cat).unwrap();

        // Prepare a clean linked git repository with baseline table.
        let checkout = tmp.path().join("ui-linked-repo");
        std::fs::create_dir_all(checkout.join("data/addrlib")).unwrap();
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        std::fs::write(checkout.join("data/addrlib/sample-ids.json"), &baseline).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&checkout)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Sledgehammer UI Test"]);
        git(&["config", "user.email", "ui-test@example.invalid"]);
        git(&["add", "."]);
        git(&["commit", "-m", "initial baseline"]);
        let main_before = git(&["rev-parse", "refs/heads/main"]).trim().to_owned();

        // Prepare stub package-sync-v1 checker script.
        let script = r#"
import hashlib, json, os, sys
args = sys.argv[1:]
opts = {args[i]: args[i+1] for i in range(2, len(args), 2)}
b_bytes = open(opts["--baseline"], "rb").read()
m_bytes = open(os.path.join(opts["--package"], "manifest.json"), "rb").read()
p_bytes = open(os.path.join(opts["--package"], "table.shrt"), "rb").read()
m = json.loads(m_bytes)
t = json.loads(b_bytes)
t["table_version"] = 2
t["builds"][m["build"]] = {"offsets": {s["key"]: s["id"] for s in m["symbols"]}, "held": []}
c_bytes = (json.dumps(t, indent=2) + "\n").encode("utf-8")
open(opts["--out-candidate"], "wb").write(c_bytes)
print(json.dumps({
    "schema": "sledgehammer.sync-preview/1",
    "protocol": "package-sync-v1",
    "framework": "ui-ext",
    "library": m["library"],
    "build": m["build"],
    "release": m["release"],
    "manifest_sha256": hashlib.sha256(m_bytes).hexdigest(),
    "payload_sha256": hashlib.sha256(p_bytes).hexdigest(),
    "baseline_sha256": hashlib.sha256(b_bytes).hexdigest(),
    "candidate_sha256": hashlib.sha256(c_bytes).hexdigest(),
    "table_revision": 2,
    "min_reader": 1,
    "diff": {"added": [s["key"] for s in m["symbols"]], "moved": [], "restored": [], "held": [], "unchanged": []},
    "warnings": [],
}))
"#;
        #[cfg(unix)]
        let checker = {
            use std::os::unix::fs::PermissionsExt;
            let p = tmp.path().join("ui-sync-checker");
            std::fs::write(&p, format!("#!/usr/bin/env python3\n{script}")).unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
            p
        };
        #[cfg(windows)]
        let checker = {
            let py = tmp.path().join("ui_sync_checker.py");
            std::fs::write(&py, script).unwrap();
            let bat = tmp.path().join("ui-sync-checker.cmd");
            std::fs::write(&bat, format!("@python \"{}\" %*\r\n", py.display())).unwrap();
            bat
        };

        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Path(root.clone()), false, None, false);
        settle(&mut app);
        let mut h = Harness {
            ctx,
            app,
            scale: 1.,
        };
        let size = egui::vec2(1280., 2600.);
        let settle_guided = |h: &mut Harness| {
            for _ in 0..500 {
                h.sized_frame(vec![], size);
                if !h.app.guided.is_busy() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("guided sync task did not finish");
        };
        let click_sized = |h: &mut Harness, label: &str| {
            let tree = h.sized_frame(vec![], size);
            let r = find(&tree, label).bounds().unwrap();
            assert!(
                r.x0 >= 0. && r.x1 <= size.x as f64 && r.y0 >= 0. && r.y1 <= size.y as f64,
                "{label} outside viewport {r:?}"
            );
            let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
            for pressed in [true, false] {
                h.sized_frame(
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Primary,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    size,
                );
            }
        };

        h.sized_frame(vec![], size);
        // Attach a profile with [profiles.sync] and point Step 4 at our temp checkout & test checker.
        h.app.snapshot.as_mut().unwrap().profile = Some(crate::profiles::Profile {
            framework_id: "ui-ext".into(),
            framework_name: "UI EXT".into(),
            slug: "ui-game".into(),
            title: "UI Game".into(),
            exe: "sample.exe".into(),
            installed: true,
            sync: Some(crate::profiles::SyncConfig {
                protocol: "package-sync-v1".into(),
                library: "uix.core".into(),
                table_path: "data/addrlib/sample-ids.json".into(),
                requirements: None,
                branch_prefix: "sledgehammer".into(),
            }),
            ..Default::default()
        });
        h.app.guided.step = goals::GuidedStep::Export;
        h.app.guided.exe_input = exe_path.display().to_string();
        h.app.guided.sync_checkout_dir = checkout.display().to_string();
        h.app.guided.test_sync_checker = Some(checker);

        let before_tree = h.sized_frame(vec![], size);
        find(&before_tree, "LINKED FRAMEWORK SYNC");
        find(&before_tree, "Trusted checker ready");

        // Stage 1: Preview Framework Sync (read-only on linked checkout).
        click_sized(&mut h, "Preview Framework Sync");
        settle_guided(&mut h);
        let preview_tree = h.sized_frame(vec![], size);
        find(&preview_tree, "Added: 1");
        find(&preview_tree, "Approve & Commit to New Branch");
        assert_eq!(git(&["symbolic-ref", "--short", "HEAD"]).trim(), "main");
        assert_eq!(
            std::fs::read_to_string(checkout.join("data/addrlib/sample-ids.json")).unwrap(),
            baseline
        );

        // Stage 2: Approve & Commit to New Branch (never main).
        click_sized(&mut h, "Approve & Commit to New Branch");
        settle_guided(&mut h);
        let applied_tree = h.sized_frame(vec![], size);
        find(&applied_tree, "Open Framework Checkout");
        find(&applied_tree, "Copy git push command");

        let new_branch = git(&["symbolic-ref", "--short", "HEAD"]).trim().to_owned();
        assert!(new_branch.starts_with("sledgehammer/r1-"), "{new_branch}");
        assert_eq!(git(&["rev-parse", "refs/heads/main"]).trim(), main_before);
        assert_eq!(
            git(&["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"]).trim(),
            "data/addrlib/sample-ids.json"
        );
    }

    #[test]
    fn guided_live_approval_inbox_separates_needs_decision_from_clear_batch() {
        use sledgehammer_discover::{
            approvals::{
                load_approval_queue, record_replication_attempt, submit_approval_request,
                ApprovalDecision, ApprovalRequestKind, NewReplicationAttempt, ReplicationOutcome,
                ReplicationStrategy, SubmitApprovalRequest,
            },
            attest::Attestation,
            goals::{
                open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
                GoalCandidate, GoalStatus,
            },
            naming::file_sha256,
        };
        use sledgehammer_scan::{BytePattern, PeImage, Rva, Signature, TargetKind};

        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let exe_path = tmp.path().join("source/sample.exe");
        let exe_bytes = std::fs::read(&exe_path).unwrap();
        let build = file_sha256(&exe_bytes);
        let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
        let sample = sledgehammer_scan::testing::sample_game(0, false, false);
        let fn_rva_1 = sample.expected[0].1;
        let fn_rva_2 = sample.expected[1].1;

        let make_pat = |rva: u32| -> Signature {
            let bytes = img.read(Rva(rva), 16).unwrap();
            let s = bytes
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            Signature::Pattern {
                pattern: BytePattern::parse(&s).unwrap(),
                offset: 0,
                rip: None,
            }
        };

        // Seed 2 function leads on disk:
        //  - goal_clear: corroborated (confirmed replication) -> HighConfidenceReady
        //  - goal_hard: inconclusive replication + testing suggestion -> NeedsHumanJudgement
        let (mut cat, _) = open_or_init_project(&root).unwrap();
        let fn_ids: Vec<String> = cat
            .goals
            .iter()
            .filter(|g| g.kind == TargetKind::Function)
            .map(|g| g.id.clone())
            .collect();
        let goal_clear = fn_ids[0].clone();
        let goal_hard = fn_ids[1].clone();

        for (gid, rva) in [(&goal_clear, fn_rva_1), (&goal_hard, fn_rva_2)] {
            let (id, kind, summary, by) = if gid == &goal_clear {
                (
                    format!("trace-heldout:{gid}:0x{rva:X}"),
                    EvidenceKind::LiveDifferential,
                    "Held-out action trace confirmed",
                    Attestation::tool(
                        sledgehammer_discover::attest::tool_names::TRACE_CONFIRM_BOUND,
                        "1.0.0",
                    )
                    .unwrap(),
                )
            } else {
                (
                    format!("ev-{gid}"),
                    EvidenceKind::StaticAnchor,
                    "Direct anchor match",
                    Attestation::agent("test-agent").unwrap(),
                )
            };
            cat.propose_lead(
                gid,
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(rva),
                    fn_rva: None,
                    signatures: vec![make_pat(rva)],
                    contract: None,
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: None,
                    verification_errors: Vec::new(),
                    counterevidence: Some(
                        "Checked rival fixture functions; excluded based on unique prologue and callers."
                            .into(),
                    ),
                },
                vec![EvidenceItem {
                    id,
                    kind,
                    stance: EvidenceStance::Supporting,
                    summary: summary.into(),
                    source_ref: format!("fn:0x{rva:08X}"),
                    build: build.clone(),
                    project_revision: None,
                    target_value: Some(rva),
                    stale: false,
                    attested_by: Some(by),
                }],
            )
            .unwrap();
            assert!(cat.verify_goal(gid, &img, &build).unwrap().ok);
        }
        save_to_project(&root, &cat).unwrap();

        // Two tool-run structural checks corroborate the address (only tool-checked roads
        // count), alongside the held-out trace for the clear goal.
        for (strategy, tool) in [
            (ReplicationStrategy::RivalElimination, "fixture-rival-check"),
            (ReplicationStrategy::StructSlice, "fixture-struct-slice"),
        ] {
            record_replication_attempt(
                &root,
                NewReplicationAttempt {
                    goal_id: goal_clear.clone(),
                    strategy,
                    hypothesis: "Rival functions do not share this call path.".into(),
                    command: format!("goals inspect --rva 0x{fn_rva_1:X}"),
                    outcome: ReplicationOutcome::Confirmed,
                    summary: "Confirmed unique caller hierarchy and excluded rival.".into(),
                    evidence_refs: vec![format!("fn:0x{fn_rva_1:08X}")],
                    suggested_human_test: None,
                    attested_by: Attestation::tool(tool, "1.0.0").unwrap(),
                },
            )
            .unwrap();
        }
        submit_approval_request(
            &root,
            SubmitApprovalRequest {
                goal_id: goal_clear.clone(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Corroborated clear goal ready for batch approval".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: Vec::new(),
                requested_by: "cli".into(),
            },
        )
        .unwrap();

        record_replication_attempt(
            &root,
            NewReplicationAttempt {
                goal_id: goal_hard.clone(),
                strategy: ReplicationStrategy::RivalElimination,
                hypothesis: "Indirect caller should resolve statically.".into(),
                command: format!("goals inspect --rva 0x{fn_rva_2:X}"),
                outcome: ReplicationOutcome::Inconclusive,
                summary: "Indirect virtual dispatch could not distinguish two callers statically."
                    .into(),
                evidence_refs: vec![format!("fn:0x{fn_rva_2:08X}")],
                suggested_human_test: Some(
                    "Trigger the action in-game and run a 30s action trace to confirm.".into(),
                ),
                attested_by: Attestation::agent("mcp").unwrap(),
            },
        )
        .unwrap();
        let hard_req_id = match submit_approval_request(
            &root,
            SubmitApprovalRequest {
                goal_id: goal_hard.clone(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Need maintainer judgement after inconclusive static check".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: Vec::new(),
                requested_by: "mcp".into(),
            },
        )
        .unwrap()
        {
            sledgehammer_discover::approvals::SubmitApprovalOutcome::Queued { request, .. } => {
                request.id
            }
            _ => panic!("expected queued escalated request"),
        };

        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut app = Desktop::new(&ctx, Launch::Path(root.clone()), false, None, false);
        settle(&mut app);
        app.approvals.refresh_now(&root);
        app.guided.step = goals::GuidedStep::Goals;
        app.guided.exe_input = exe_path.display().to_string();

        let mut h = Harness {
            ctx,
            app,
            scale: 1.,
        };
        let size = egui::vec2(1200., 1800.);
        let click_sized = |h: &mut Harness, label: &str| {
            let tree = h.sized_frame(vec![], size);
            let r = find(&tree, label).bounds().unwrap();
            let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
            for pressed in [true, false] {
                h.sized_frame(
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Primary,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    size,
                );
            }
        };
        let settle_guided = |h: &mut Harness| {
            for _ in 0..500 {
                h.sized_frame(vec![], size);
                if !h.app.guided.is_busy() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(!h.app.guided.is_busy(), "guided task timed out");
            h.app.approvals.refresh_now(&root);
        };

        let tree = h.sized_frame(vec![], size);
        // Stepper badge counts ONLY Needs Your Decision (1), NOT the Clear & Ready batch!
        find(&tree, "3. Goals Board (1)");
        find(&tree, "Needs Your Decision (1)");
        find(&tree, "What the AI already tried");
        find(&tree, "Suggested tests");
        find(&tree, "Clear & Ready (1) -- corroborated & verified");
        find(&tree, "Approve All 1 Clear");
        // Only the decision card lacks semantic support.
        assert!(!tree
            .nodes
            .iter()
            .any(|(_, n)| n.label() == Some("1 with meaning only claimed")));
        find(&tree, "Meaning only claimed");
        find(&tree, "  - [rival_elimination -> inconclusive; an agent's claim (agent:mcp)] Indirect virtual dispatch could not distinguish two callers statically.");
        assert!(
            !tree.nodes.iter().any(|(_, n)| n
                .label()
                .is_some_and(|l| l.contains('✓') || l.contains('⏸'))),
            "Inbox UI must use pure ASCII glyphs"
        );
        h.app.approvals.show_clear_details = true;
        let tree = h.sized_frame(vec![], size);
        let claimed_markers = tree
            .nodes
            .iter()
            .filter(|(_, n)| n.label().or(n.value()) == Some("Meaning only claimed"))
            .count();
        assert!(
            claimed_markers == 1,
            "expected the marker only on the decision card, got {claimed_markers}"
        );
        h.app.approvals.show_clear_details = false;

        // 1. Click "Approve All 1 Clear" -> approves `goal_clear` on EXE and writes decisions.jsonl!
        click_sized(&mut h, "Approve All 1 Clear");
        settle_guided(&mut h);
        let (after_batch, _) = open_or_init_project(&root).unwrap();
        assert_eq!(
            after_batch.get(&goal_clear).unwrap().status,
            GoalStatus::Approved
        );
        assert_eq!(
            after_batch.get(&goal_hard).unwrap().status,
            GoalStatus::Lead
        );

        // 2. Enter a note on the escalated request and click "Ask AI to Check Live"!
        h.app.approvals.decision_reasons.insert(
            hard_req_id.clone(),
            "Run a short live trace to settle this".into(),
        );
        h.sized_frame(vec![], size);
        click_sized(&mut h, "Ask AI to Check Live");
        settle_guided(&mut h);

        let final_q = load_approval_queue(&root).unwrap();
        assert_eq!(final_q.counts.pending_clear, 0);
        assert_eq!(final_q.counts.pending_needs_decision, 0);
        assert_eq!(final_q.counts.decided, 2);
        let hard_dec = final_q
            .decided
            .iter()
            .find(|d| d.request.id == hard_req_id)
            .expect("hard request decided");
        assert_eq!(hard_dec.decision.decision, ApprovalDecision::NeedsLiveCheck);
    }

    /// The Autopilot view's tests share this module's harness.
    mod autopilot_ui {
        include!("ui/autopilot_tests.rs");
    }
}
