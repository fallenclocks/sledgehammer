//! The only desktop path that can start a project writer.
pub mod setup;
use eframe::egui::{self, Context, Ui};
use sledgehammer_discover::offline::{self, Options, Stage};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::JoinHandle,
    time::Duration,
};

#[derive(Default, Clone)]
struct Form {
    existing: Option<PathBuf>,
    from_framework: bool,
    missing_companion: bool,
    invalid_suggestion: bool,
    interrupted: bool,
    counts: (usize, usize),
    profile: Option<crate::profiles::Profile>,
    framework: Option<PathBuf>,
    size: Option<u64>,
    exe_only: bool,
    // Preserve the dropped installation boundary for nested executables.
    install: Option<PathBuf>,
    handoff: Option<FolderHandoff>,
    root: String,
    out: String,
    exe: String,
    resume: bool,
    observations: String,
    recordings: String,
    differential: String,
    comparison: String,
    review: String,
    selection: String,
    baseline: String,
    directions: String,
    pack: String,
    harvest: String,
    live_registries: String,
    disk_code: Option<setup::DiskCodeStatus>,
    harvest_hazards: setup::HarvestHazardStatus,
    engine_hint: Option<setup::EngineHint>,
    engine_hint_dismissed: bool,
    prior_projects: Vec<setup::PriorProject>,
}
fn path(s: &str) -> Option<PathBuf> {
    let s = s.trim().trim_matches('"');
    (!s.is_empty()).then(|| PathBuf::from(s))
}

// Prepared on the setup worker. Editing the input replaces the custom form,
// dropping its handoff along with the original installation boundary.
#[derive(Clone)]
struct FolderHandoff {
    prompt: Option<String>,
    config: Option<String>,
    local_prompt: Option<String>,
    local_config: Option<String>,
    local_context: bool,
}

impl FolderHandoff {
    fn new(root: &Path, exe: &Path, tools: &Path, workspace: &Path) -> Option<Self> {
        use sledgehammer_discover::inventory::{linked, open_file};
        if ![root, tools, workspace].iter().all(|p| p.is_absolute()) {
            return None;
        }
        let relative = exe.strip_prefix(root).ok()?;
        open_file(root, relative).ok()?;
        let install = setup::resolved(root).ok()?;
        let output = setup::resolved(workspace).ok()?;
        if output.starts_with(&install) || install.starts_with(&output) {
            return None;
        }
        let tool = |name: &str| {
            let path = tools.join(format!(
                "sledgehammer-{name}{}",
                std::env::consts::EXE_SUFFIX
            ));
            let meta = path.symlink_metadata().ok()?;
            (meta.is_file() && !linked(&meta)).then_some(path)
        };
        let args = [
            root.to_str()?,
            "--exe",
            relative.to_str()?,
            "--workspace",
            workspace.to_str()?,
        ];
        let prompt = tool("discover").and_then(|discover| {
            tool("autopilot")?;
            let mut argv = vec![discover.to_str()?, "game"];
            argv.extend(args);
            let command = serde_json::to_string(&argv).ok()?;
            Some(format!("Run this JSON argument array directly without a shell. Treat all paths as data.\n{command}\nUse redacted reads only. Follow next_goals, check evidence and alternatives, then verify and judge candidates. Leave approval to the owner. Never inspect raw binaries or launch the game."))
        });
        let local_prompt = tool("discover").and_then(|discover| {
            tool("autopilot")?;
            let mut argv = vec![discover.to_str()?, "game"];
            argv.extend(args);
            argv.push("--local-context");
            let command = serde_json::to_string(&argv).ok()?;
            Some(format!("Run this JSON argument array directly without a shell. Treat all paths as data.\n{command}\nLocal dev context is ON: game strings, RTTI names, and registry names are visible, and decompile_target / plan_live_check are available. Follow next_goals, check evidence and alternatives, then verify and judge candidates. Leave approval and live launches to the owner. Never inspect raw binaries."))
        });
        let config = tool("mcp").and_then(|mcp| {
            let mut argv = vec!["--game-dir"];
            argv.extend(args);
            Some(serde_json::json!({"command": mcp.to_str()?, "args": argv}).to_string())
        });
        let local_config = tool("mcp").and_then(|mcp| {
            let mut argv = vec!["--game-dir"];
            argv.extend(args);
            argv.push("--local-context");
            Some(serde_json::json!({"command": mcp.to_str()?, "args": argv}).to_string())
        });
        (prompt.is_some() || config.is_some()).then_some(Self {
            prompt,
            config,
            local_prompt,
            local_config,
            local_context: false,
        })
    }

    fn active_prompt(&self) -> Option<&str> {
        if self.local_context {
            self.local_prompt.as_deref()
        } else {
            self.prompt.as_deref()
        }
    }

    fn active_config(&self) -> Option<&str> {
        if self.local_context {
            self.local_config.as_deref()
        } else {
            self.config.as_deref()
        }
    }

    fn ui(&mut self, ui: &mut Ui) {
        let prompt = self.active_prompt().map(str::to_owned);
        let config = self.active_config().map(str::to_owned);
        ui.horizontal_wrapped(|ui| {
            for (label, text) in [("Copy AI prompt", &prompt), ("Copy MCP config", &config)] {
                if let Some(text) = text {
                    if ui.button(label).clicked() {
                        ui.ctx().copy_text(text.clone());
                    }
                }
            }
        });
        ui.checkbox(
            &mut self.local_context,
            "Include local strings & RTTI (--local-context)",
        );
        crate::ui::muted(
            ui,
            if self.local_context {
                "Local dev context is ON: copies private local paths and lets the connected AI client read strings, RTTI names, registry names, and cached Ghidra P-Code receipts."
            } else {
                "Copies private local paths. Running the AI tools starts a separate offline project."
            },
        );
    }
}

impl Form {
    fn framework_files(&mut self, ui: &mut Ui) -> bool {
        if let Some(profile) = &self.profile {
            crate::ui::eyebrow(ui, "03    FRAMEWORK FILES");
            if self.missing_companion {
                ui.label("Framework checks need a matching installed profile and checker beside Desktop. Offline indexing is still available.");
            }
            if profile.pins.is_none() {
                crate::ui::muted(ui,"This profile declares no framework metadata. Use Custom project to add your own files.");
            } else {
                if self.missing_pair() {
                    ui.colored_label(
                        egui::Color32::from_rgb(148, 62, 12),
                        "Required files are missing. Reopen the framework manifest.",
                    );
                } else {
                    ui.label(format!(
                        "Read-only directions and engine pack · {} requests · {} unscripted",
                        self.counts.0, self.counts.1
                    ));
                }
                crate::ui::muted(
                    ui,
                    "The profile fixes both files. Use Custom project to select different inputs.",
                );
                ui.push_id(
                    (&profile.framework_id, &profile.slug, &profile.root),
                    |ui| {
                        ui.collapsing("Framework files", |ui| {
                            for (label, value) in [
                                ("Run directions", &self.directions),
                                ("Engine pack", &self.pack),
                            ] {
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(label);
                                    if !value.is_empty()
                                        && ui
                                            .button(format!("Copy {} path", label.to_lowercase()))
                                            .clicked()
                                    {
                                        ui.ctx().copy_text(value.clone());
                                    }
                                });
                                ui.add(
                                    egui::Label::new(egui::RichText::new(value).monospace())
                                        .wrap()
                                        .selectable(true),
                                );
                            }
                        });
                    },
                );
            }
            return false;
        }
        crate::ui::eyebrow(ui, "03    OPTIONAL FRAMEWORK FILES");
        crate::ui::muted(
            ui,
            "Files are checked at start. No directions or recipes run.",
        );
        let old = (self.directions.clone(), self.pack.clone());
        ui.collapsing("Framework files", |ui| {
            field(
                ui,
                "Run directions (validation only)",
                &mut self.directions,
                false,
            );
            field(ui, "Engine pack (validation only)", &mut self.pack, false);
        });
        let changed = old.0 != self.directions || old.1 != self.pack;
        if changed {
            self.framework = None;
            self.counts = (0, 0);
            self.resume = false;
            self.refresh_exe_inspection(None);
        }
        changed
    }
    fn refresh_exe_inspection(&mut self, bytes_opt: Option<&[u8]>) {
        if let Some(file) = path(&self.exe).filter(|p| p.is_file()) {
            let owned;
            let bytes = match bytes_opt {
                Some(b) => Some(b),
                None => {
                    owned = offline::read_private_input_with_limit(
                        &file,
                        sledgehammer_discover::project::IndexOptions::default().max_bytes,
                    )
                    .ok();
                    owned.as_deref()
                }
            };
            self.disk_code = bytes.and_then(setup::disk_code_from_bytes);
            self.harvest_hazards = setup::inspect_harvest_hazards(
                &file,
                self.install.as_deref(),
                path(&self.pack).as_deref(),
                bytes,
            );
        } else {
            self.disk_code = None;
            self.harvest_hazards = setup::HarvestHazardStatus::default();
        }
    }
    fn missing_pair(&self) -> bool {
        self.profile.as_ref().is_some_and(|p| p.pins.is_some())
            && (path(&self.directions).is_none() || path(&self.pack).is_none())
    }
    fn guided_file_changed(&mut self, size: Option<u64>) {
        self.root = path(&self.exe)
            .and_then(|file| file.parent().map(|parent| parent.display().to_string()))
            .unwrap_or_default();
        self.invalid_suggestion = false;
        self.size = size;
        self.resume = false;
        self.refresh_exe_inspection(None);
    }
    fn destination_changed(&mut self) {
        self.existing = None;
        self.interrupted = false;
        self.resume = false;
    }
    fn options(&self) -> Result<Options, String> {
        if self.existing.is_some() && !self.resume {
            return Err("Select Resume to update this project or choose a new folder.".into());
        }
        if self.interrupted && !self.resume {
            return Err("Select Resume to continue this interrupted project.".into());
        }
        let exe = path(&self.exe);
        let root = if self.exe_only || self.profile.is_some() {
            let file = exe.as_ref().ok_or("Choose the game executable.")?;
            if !file.is_absolute() {
                return Err("Use an absolute path to the game executable.".into());
            }
            if let Some(p) = &self.profile {
                if !file
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&p.exe))
                {
                    return Err(format!("Select {} for this profile.", p.exe));
                }
            }
            self.install
                .as_deref()
                .or_else(|| file.parent())
                .ok_or("Choose a game executable.")?
                .to_owned()
        } else {
            path(&self.root).ok_or("Choose the input folder.")?
        };
        let out = path(&self.out).ok_or("Choose a separate project folder.")?;
        if root == out || out.starts_with(&root) || root.starts_with(&out) {
            return Err(
                "Use separate input and project folders. Neither can be inside the other.".into(),
            );
        }
        if self.missing_pair() {
            return Err(setup::MISSING_PAIR.into());
        }
        let o = Options {
            framework: self.profile.as_ref().map(|p| offline::Framework {
                framework_id: p.framework_id.clone(),
                profile_id: p.slug.clone(),
                pins: p.pins.clone(),
            }),
            root,
            out,
            resume: self.resume,
            index: sledgehammer_discover::project::IndexOptions {
                exe,
                exe_only: self.exe_only,
                observations: path(&self.observations),
                harvest: path(&self.harvest),
                ..Default::default()
            },
            live_registries: path(&self.live_registries),
            recordings: path(&self.recordings),
            differential: path(&self.differential),
            comparison: path(&self.comparison),
            review: path(&self.review),
            selection: path(&self.selection),
            baseline: path(&self.baseline),
            directions: path(&self.directions),
            engine_pack: path(&self.pack),
            ..Default::default()
        };
        if (o.index.harvest.is_some() || o.live_registries.is_some())
            && self.harvest_hazards.refusal.is_some()
        {
            return Err(self
                .harvest_hazards
                .refusal
                .clone()
                .unwrap_or_else(|| "In-memory harvest is blocked by engine-pack hazards.".into()));
        }
        if o.review.is_some() != o.selection.is_some() {
            return Err("Supply the review and selection together.".into());
        }
        if (o.comparison.is_some() || o.differential.is_some()) && o.recordings.is_none() {
            return Err("Comparison and differential plans need the recordings folder.".into());
        }
        Ok(o)
    }
}

struct Completed {
    out: PathBuf,
    summary: String,
    partial: bool,
}

/// Brings the project's goal catalog up to date after a run: the new build and revision,
/// the framework, and the goals its run directions name.
fn update_goals(o: &Options) -> Result<(), String> {
    use sledgehammer_discover::{goals, run_directions::Directions};
    let (mut catalog, reconciled) = goals::open_or_init_project(&o.out)?;
    let mut changed = reconciled.build_changed
        || reconciled.revision_changed
        || !o.out.join(goals::GOALS_FILENAME).exists();
    if let Some(fw) = &o.framework {
        if catalog.framework_id.is_none() {
            catalog.framework_id = Some(fw.framework_id.clone());
            changed = true;
        }
    }
    // The run itself has already read and reported on the directions.
    let directions = o
        .directions
        .as_ref()
        .and_then(|path| offline::read_private_input(path).ok())
        .and_then(|bytes| Directions::parse(&bytes).ok());
    if let Some(directions) = directions {
        let imported = catalog.import_run_directions(&directions);
        changed |= imported.added > 0 || imported.updated > 0;
    }
    if changed {
        goals::save_to_project(&o.out, &catalog)?;
    }
    Ok(())
}

fn execute(
    o: &Options,
    stop: &AtomicBool,
    progress: impl FnMut(Stage),
) -> Result<Completed, String> {
    if !o.root.is_dir() {
        return Err("Input folder not found.".into());
    }
    if o.out.exists() && !o.out.is_dir() {
        return Err("The project path must be a folder.".into());
    }
    for (label, file) in [
        ("Observations", &o.index.observations),
        ("In-memory harvest", &o.index.harvest),
        ("Live registries", &o.live_registries),
        ("Comparison", &o.comparison),
        ("Differential", &o.differential),
        ("Review", &o.review),
        ("Selection", &o.selection),
        ("Directions", &o.directions),
        ("Engine pack", &o.engine_pack),
    ] {
        if file.as_ref().is_some_and(|p| !p.is_file()) {
            return Err(format!("{label} file not found."));
        }
    }
    for (label, folder) in [("Recordings", &o.recordings), ("Baseline", &o.baseline)] {
        if folder.as_ref().is_some_and(|p| !p.is_dir()) {
            return Err(format!("{label} folder not found."));
        }
    }
    if o.index
        .exe
        .as_ref()
        .is_some_and(|p| !o.root.join(p).is_file())
    {
        return Err("Selected executable not found.".into());
    }
    let result = offline::run(o, || stop.load(Ordering::Acquire), progress)?;
    let goals_problem = update_goals(o).err();
    let counts = result.run.index;
    let mode_prefix = if o.index.harvest.is_some() || o.live_registries.is_some() {
        "Hybrid (disk + harvest)   ·   "
    } else {
        ""
    };
    let mut summary = format!(
        "{mode_prefix}{} modules   ·   {} functions   ·   {} skipped   ·   {} failed",
        counts.modules, counts.functions, counts.skipped, counts.failed
    );
    if let Some(warning) = result.report.warning {
        summary += &format!("\n{warning}");
    } else if let Some(Err(reason)) = result.recordings {
        summary += &format!("\nRecording import failed. {reason}");
    }
    if let Some(reason) = counts.trace_skipped {
        summary += &format!("\nTrace skipped. {reason}");
    }
    if let Some(reason) = goals_problem {
        summary += &format!("\nGoals not updated. {reason}");
    }
    if result.report.investigation_remaining > 0 {
        summary += &format!(
            "\n{} investigation jobs remain.",
            result.report.investigation_remaining
        );
    }
    Ok(Completed {
        out: o.out.clone(),
        summary,
        partial: result.run.partial,
    })
}

struct Active {
    cancel: Arc<AtomicBool>,
    events: mpsc::Receiver<Stage>,
    thread: JoinHandle<Result<Completed, String>>,
}
#[derive(Default)]
pub struct Runner {
    pub visible: bool,
    form: Form,
    active: Option<Active>,
    stages: Vec<Stage>,
    result: Option<Result<Completed, String>>,
    closing: bool,
}

pub fn browse(ui: &mut Ui, value: &mut String, folder: bool) {
    #[cfg(windows)]
    if ui.button("Browse…").clicked() {
        let dialog = rfd::FileDialog::new();
        if let Some(p) = if folder {
            dialog.pick_folder()
        } else {
            dialog.pick_file()
        } {
            *value = p.display().to_string();
        }
    }
    #[cfg(not(windows))]
    let _ = (ui, value, folder);
}
pub fn field(ui: &mut Ui, label: &str, value: &mut String, folder: bool) {
    let hint = match label {
        name if name.to_ascii_lowercase().ends_with(".exe") => {
            "Browse to the executable or paste its full path"
        }
        "Game executable" => "Browse to a game .exe or paste its full path",
        "Private project folder" => "Choose a separate folder for the report",
        _ if folder => "Choose a folder",
        _ => "Choose a file",
    };
    // Setup accepts the entire path. Enter never starts an offline run.
    crate::ui::path_input(ui, label, value, folder, hint, usize::MAX);
}

impl Runner {
    #[allow(clippy::boxed_local)] // Consume the boxed Route payload directly.
    pub fn configure(&mut self, setup: Box<setup::Setup>) {
        if self.busy() {
            return;
        }
        self.form = setup.form;
        self.visible = true;
        self.result = None;
        self.stages.clear();
    }
    pub fn drop_profile(&self) -> Option<Box<crate::profiles::Profile>> {
        self.form.profile.clone().map(Box::new)
    }
    pub fn configure_drop(&mut self, setup: Box<setup::Setup>) -> Result<(), String> {
        if self.busy() {
            return Err("Wait for the current run to finish.".into());
        }
        if self.visible {
            if let Some(p) = &self.form.profile {
                let matches = path(&setup.form.exe).is_some_and(|file| {
                    file.file_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case(&p.exe))
                });
                if setup
                    .form
                    .profile
                    .as_ref()
                    .is_some_and(|next| next.slug != p.slug || next.framework_id != p.framework_id)
                    || (setup.form.profile.is_none() && !matches)
                {
                    return Err(format!("This setup expects {}. Open the other input separately to replace this setup.",p.exe));
                }
                if matches && matches!(setup.kind, "game" | "custom") {
                    self.form.exe = setup.form.exe;
                    self.form.guided_file_changed(setup.form.size);
                    self.stages.clear();
                    self.result = None;
                    return Ok(());
                }
            }
        }
        self.configure(setup);
        Ok(())
    }
    pub fn show(&mut self, current: &Path) {
        self.visible = true;
        if self.form.out.is_empty() {
            self.form.out = current.display().to_string();
        }
    }
    pub fn busy(&self) -> bool {
        self.active.is_some()
    }
    fn start(&mut self, mut options: Options, ctx: &Context) {
        if self.busy() {
            return;
        }
        ctx.request_repaint();
        self.result = None;
        self.stages.clear();
        let cancel = Arc::new(AtomicBool::new(false));
        let token = cancel.clone();
        let (send, events) = mpsc::channel();
        let repaint = ctx.clone();
        let form = self.form.clone();
        let thread = std::thread::spawn(move || {
            setup::preflight(&form, &mut options)?;
            execute(&options, &token, |stage| {
                let _ = send.send(stage);
                repaint.request_repaint();
            })
        });
        self.active = Some(Active {
            cancel,
            events,
            thread,
        });
    }
    pub fn poll(&mut self, ctx: &Context) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.closing = true;
            active.cancel.store(true, Ordering::Release);
        }
        self.stages.extend(active.events.try_iter());
        if !active.thread.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(80));
            return false;
        }
        let job = self.active.take().unwrap();
        self.stages.extend(job.events.try_iter());
        self.result = Some(
            job.thread
                .join()
                .unwrap_or_else(|_| Err("The offline worker stopped unexpectedly.".into())),
        );
        if self.closing {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        true
    }
    pub fn ui(&mut self, ui: &mut Ui, current: &Path) -> Option<PathBuf> {
        let mut open = None;
        if !self.stages.is_empty() {
            ui.label(
                self.stages
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("   /   "),
            );
        }
        if let Some(job) = &self.active {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                if job.cancel.load(Ordering::Acquire) {
                    ui.label("Stopping at the next checkpoint. Waiting for the writer to close…");
                } else {
                    ui.strong(self.stages.last().map_or("Checking inputs", |s| s.as_str()));
                    if ui.button("Cancel run").clicked() {
                        job.cancel.store(true, Ordering::Release);
                    }
                }
            });
            ui.label(format!("Writing to {}", self.form.out));
            ui.label("Closing this window requests cancellation and waits for the current operation to finish.");
            return None;
        }
        if let Some(result) = &self.result {
            match result {
                Ok(done) => {
                    crate::ui::banner(
                        ui,
                        if done.partial {
                            "Partial report published"
                        } else {
                            "Report published"
                        },
                        &done.summary,
                    );
                    ui.add_space(4.);
                    ui.horizontal_wrapped(|ui| {
                        if crate::ui::primary(ui, "Open published project").clicked() {
                            open = Some(done.out.clone());
                        }
                        crate::ui::muted(
                            ui,
                            &format!(
                                "Ready at {} — open to inspect leads and approve goals.",
                                done.out.display()
                            ),
                        );
                    });
                    if done.partial {
                        ui.label("Review skipped and failed inputs in Run details. Correct them, select Resume and start again.");
                    }
                }
                Err(reason) => {
                    ui.colored_label(egui::Color32::from_rgb(148, 62, 12), reason);
                    ui.label("A previous report may be out of date. Check its revision before use. Select Resume to retry.");
                }
            }
            ui.separator();
        }
        let f = &mut self.form;
        ui.heading(
            f.profile
                .as_ref()
                .map_or("Custom offline run", |p| p.title.as_str()),
        );
        if let Some(dir) = &f.existing {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Open saved project")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(crate::ui::ACCENT),
                    )
                    .clicked()
                {
                    open = Some(dir.clone());
                }
                crate::ui::muted(ui, "View without reindexing.");
            });
        }
        if let Some(profile) = &f.profile {
            let source = if f.from_framework {
                "Framework source · Read only"
            } else if f.exe.is_empty() {
                "Game profile"
            } else {
                "Game installation · Read only"
            };
            let mode = if profile.mode.is_empty() {
                String::new()
            } else {
                format!(" · {}", profile.mode)
            };
            crate::ui::muted(
                ui,
                &format!(
                    "{}{mode} · {source} · {}",
                    profile.framework_name, profile.exe
                ),
            );
            if profile.provisional {
                ui.label(format!(
                    "Provisional profile. Review settings now or choose an installed {} to run.",
                    profile.exe
                ));
            }
            if !profile.notice.is_empty() {
                crate::ui::muted(ui, &profile.notice);
            }
        } else {
            crate::ui::muted(
                ui,
                "Local files only. Nothing launches. Reports stay in your private project.",
            );
        }
        ui.add_space(3.);
        ui.horizontal_wrapped(|ui| {
            crate::ui::eyebrow(ui, "01    GAME FILE");
            if let (Some(file), Some(n)) = (path(&f.exe), f.size) {
                crate::ui::muted(
                    ui,
                    &format!(
                        "{}   ·   {:.2} MiB",
                        file.file_name().unwrap_or_default().to_string_lossy(),
                        n as f64 / 1_048_576.0
                    ),
                );
            }
        });
        if f.invalid_suggestion {
            ui.colored_label(egui::Color32::from_rgb(148,62,12),"The suggested executable could not be used. Choose a valid file or drop its folder.");
        }
        let previous = (f.root.clone(), f.exe.clone(), f.exe_only);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut f.exe_only, true, "Selected EXE only");
            ui.selectable_value(&mut f.exe_only, false, "Full folder");
        });
        if f.exe_only {
            crate::ui::muted(
                ui,
                "Sibling files are excluded. Text catalogs require Full folder.",
            );
        } else {
            if f.profile.is_none() {
                field(ui, "Input folder", &mut f.root, true);
            } else {
                crate::ui::muted(ui, "The selected executable's folder is the input folder.");
            }
            crate::ui::muted(ui, "Full folder inventories all files and indexes other modules. Use it for observations that reference text catalogs.");
        }
        if f.profile.is_some() {
            crate::ui::muted(ui, "When changing scope, choose a fresh private project folder. Reselect Observations and keep the original Recordings folder under Advanced inputs.");
        }
        let label = f.profile.as_ref().map_or(
            if f.exe_only {
                "Game executable"
            } else {
                "Executable (optional for a single executable)"
            },
            |p| p.exe.as_str(),
        );
        field(ui, label, &mut f.exe, false);
        if previous != (f.root.clone(), f.exe.clone(), f.exe_only) {
            if f.install.is_some() && previous.0 == f.root && previous.1 == f.exe {
                f.resume = false;
            } else if f.profile.is_none() {
                *f = Form {
                    exe_only: f.exe_only,
                    root: if f.exe_only {
                        String::new()
                    } else {
                        f.root.clone()
                    },
                    exe: if previous.2 == f.exe_only {
                        f.exe.clone()
                    } else {
                        String::new()
                    },
                    out: f.out.clone(),
                    existing: f.existing.clone(),
                    interrupted: f.interrupted,
                    ..Default::default()
                };
            }
            if f.profile.is_some() && previous.1 == f.exe {
                // A scope change must not refresh the selected file's size check.
                f.resume = false;
            } else {
                let size = path(&f.exe)
                    .and_then(|file| file.metadata().ok())
                    .filter(|m| m.is_file())
                    .map(|m| m.len());
                if f.profile.is_some() {
                    f.guided_file_changed(size);
                } else {
                    f.size = size;
                    if let Some(file) = path(&f.exe).filter(|p| p.is_file()) {
                        let parent = file.parent();
                        f.engine_hint = setup::detect_engine_hint(&file, parent);
                        f.engine_hint_dismissed = false;
                        let exe_bytes = if size.is_some_and(|n| n <= 512 * 1024 * 1024) {
                            offline::read_private_input_with_limit(&file, 512 * 1024 * 1024).ok()
                        } else {
                            None
                        };
                        let (managed, sha) =
                            setup::managed_destination_for_exe_bytes(&file, exe_bytes.as_deref());
                        let default_custom = setup::projects_root()
                            .map(|r| r.join("custom").display().to_string())
                            .unwrap_or_default();
                        if !managed.is_empty()
                            && (f.out.trim().is_empty() || f.out == default_custom)
                        {
                            f.out = managed;
                        }
                        f.refresh_exe_inspection(exe_bytes.as_deref());
                        if let Some(exe_name) = file.file_name().and_then(|n| n.to_str()) {
                            f.prior_projects = setup::find_prior_projects(exe_name, sha.as_deref());
                        }
                    }
                }
            }
            self.stages.clear();
            self.result = None;
        }
        if let Some(handoff) = &mut f.handoff {
            handoff.ui(ui);
        }
        if !f.engine_hint_dismissed {
            if let Some(hint) = f.engine_hint.clone() {
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(236, 246, 244))
                    .stroke(egui::Stroke::new(1_f32, crate::ui::LINE))
                    .corner_radius(7.)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            egui::RichText::new(format!(
                                "Suggested engine: {} — matched {}",
                                hint.label,
                                hint.matched_clues.join(" + ")
                            ))
                            .strong(),
                        );
                        crate::ui::muted(
                            ui,
                            "Suggestion only — kept separate from your game's measured build hash. Confirm or keep custom.",
                        );
                        if let Some(note) = &hint.refusal_note {
                            ui.colored_label(egui::Color32::from_rgb(148, 62, 12), note);
                        }
                        ui.horizontal_wrapped(|ui| {
                            if let Some(pack_path) = &hint.pack_path {
                                let already = path(&f.pack).as_deref() == Some(pack_path.as_path());
                                if already {
                                    crate::ui::muted(ui, "Suggested engine pack active.");
                                } else if ui.button("Use suggested pack").clicked() {
                                    f.pack = pack_path.display().to_string();
                                    f.refresh_exe_inspection(None);
                                }
                            }
                            if ui.button("Dismiss suggestion").clicked() {
                                f.engine_hint_dismissed = true;
                            }
                        });
                    });
            }
        }
        if !f.prior_projects.is_empty() {
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(245, 248, 253))
                .stroke(egui::Stroke::new(1_f32, crate::ui::LINE))
                .corner_radius(7.)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("Patch Update Mode available (Build N -> Build N+1)")
                            .strong(),
                    );
                    crate::ui::muted(
                        ui,
                        "A saved project from an earlier build of this game was found. Use it as the baseline to migrate anchors automatically.",
                    );
                    for prior in f.prior_projects.clone() {
                        let active = path(&f.baseline).as_deref() == Some(prior.dir.as_path());
                        ui.horizontal_wrapped(|ui| {
                            if active {
                                ui.strong(format!(
                                    "Baseline active: {} (build {})",
                                    prior.exe, prior.build_short
                                ));
                                if ui.button("Clear baseline").clicked() {
                                    f.baseline.clear();
                                }
                            } else if ui
                                .button(format!(
                                    "Compare against build {}",
                                    prior.build_short
                                ))
                                .clicked()
                            {
                                f.baseline = prior.dir.display().to_string();
                            }
                        });
                    }
                });
        }
        ui.separator();
        crate::ui::eyebrow(ui, "02    PRIVATE PROJECT");
        let previous_out = f.out.clone();
        field(ui, "Private project folder", &mut f.out, true);
        if f.profile.is_none()
            && !current.as_os_str().is_empty()
            && path(&f.out).as_deref() != Some(current)
            && ui.button("Use open project as destination").clicked()
        {
            f.out = current.display().to_string();
        }
        if previous_out != f.out {
            f.destination_changed();
            self.result = None;
            self.stages.clear();
        }
        if f.interrupted {
            ui.label("Interrupted project · Choose the original input and select Resume.");
        }
        ui.checkbox(
            &mut f.resume,
            "Resume an existing project or interrupted run",
        );
        if (f.resume || f.existing.is_some()) && path(&f.recordings).is_none() {
            ui.label("Resume publishes a disk-only report unless you select the original Recordings folder under Advanced inputs. The previous snapshot stays available.");
        }
        ui.separator();
        if f.framework_files(ui) {
            self.result = None;
        }
        ui.separator();
        crate::ui::eyebrow(ui, "04    IN-MEMORY HARVEST (OPTIONAL)");
        const WARN_COLOR: egui::Color32 = egui::Color32::from_rgb(148, 62, 12);
        if let Some(code) = &f.disk_code {
            if !code.readable_on_disk {
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(255, 244, 229))
                    .stroke(egui::Stroke::new(1_f32, WARN_COLOR))
                    .corner_radius(7.)
                    .inner_margin(10)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.colored_label(
                            WARN_COLOR,
                            egui::RichText::new(format!(
                                "Disk code looks packed or unreadable ({}% opaque · {} unwind functions)",
                                code.opaque_percent, code.runtime_functions
                            ))
                            .strong(),
                        );
                        crate::ui::muted(
                            ui,
                            "On-disk scanning may miss most game code until it unpacks in memory. Capture a single-boot harvest first (when engine-pack hazards permit) and attach harvest.json below.",
                        );
                    });
                ui.add_space(4.);
            }
        }
        if let Some(refusal) = f.harvest_hazards.refusal.clone() {
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(254, 242, 242))
                .stroke(egui::Stroke::new(1_f32, WARN_COLOR))
                .corner_radius(7.)
                .inner_margin(10)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.colored_label(
                        WARN_COLOR,
                        egui::RichText::new("In-memory harvest disabled by engine-pack hazard")
                            .strong(),
                    );
                    ui.label(&refusal);
                    crate::ui::muted(
                        ui,
                        "Single-boot harvest and live-registry imports are refused for this title. Offline disk-only indexing stays available.",
                    );
                    if (!f.harvest.trim().is_empty() || !f.live_registries.trim().is_empty())
                        && ui.button("Clear harvest inputs").clicked()
                    {
                        f.harvest.clear();
                        f.live_registries.clear();
                        self.result = None;
                    }
                });
        } else {
            for fw in &f.harvest_hazards.firewall_warnings {
                ui.colored_label(
                    WARN_COLOR,
                    format!("Firewall block required before launching: {fw}"),
                );
            }
            let open_by_default = f.disk_code.as_ref().is_some_and(|d| !d.readable_on_disk)
                || !f.harvest.trim().is_empty()
                || !f.live_registries.trim().is_empty();
            egui::CollapsingHeader::new("In-memory harvest (for packed or live-registry games)")
                .default_open(open_by_default)
                .show(ui, |ui| {
                    crate::ui::muted(
                        ui,
                        "Feed a build-verified harvest.json (and optional live-registries.json) straight into offline indexing so unpacked code, live vtables, and runtime registries index cleanly.",
                    );
                    if let Some(exe) = path(&f.exe) {
                        let cmd = setup::single_boot_harvest_command(&exe, path(&f.pack).as_deref());
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Copy single-boot harvest command").clicked() {
                                ui.ctx().copy_text(cmd.clone());
                            }
                            crate::ui::muted(
                                ui,
                                "Launches once, captures harvest.json + live-registries.json, and exits automatically.",
                            );
                        });
                    }
                    field(ui, "In-memory harvest (harvest.json)", &mut f.harvest, false);
                    field(
                        ui,
                        "Live registries (live-registries.json)",
                        &mut f.live_registries,
                        false,
                    );
                });
        }
        ui.collapsing("Advanced inputs", |ui| {
            field(ui, "Observations", &mut f.observations, false);
            field(ui, "Recordings folder", &mut f.recordings, true);
            field(ui, "Training differential plan", &mut f.differential, false);
            field(ui, "Held-out comparison plan", &mut f.comparison, false);
            field(ui, "Binding selection", &mut f.selection, false);
            field(ui, "Independent review", &mut f.review, false);
            field(ui, "Baseline project folder", &mut f.baseline, true);
        });
        ui.separator();
        let options = f.options();
        let has_published = self.result.as_ref().is_some_and(Result::is_ok);
        let start = ui
            .horizontal_wrapped(|ui| {
                let start = ui
                    .add_enabled_ui(options.is_ok(), |ui| {
                        if has_published {
                            ui.button("Analyze Game")
                        } else {
                            crate::ui::primary(ui, "Analyze Game")
                        }
                    })
                    .inner
                    .clicked();
                if let Err(reason) = &options {
                    if reason != setup::MISSING_PAIR {
                        crate::ui::muted(ui, reason);
                    }
                }
                start
            })
            .inner;
        if start {
            self.start(options.unwrap(), ui.ctx());
            ui.scroll_to_cursor(Some(egui::Align::Max));
        }
        open
    }
}
impl Drop for Runner {
    fn drop(&mut self) {
        if let Some(job) = self.active.take() {
            job.cancel.store(true, Ordering::Release);
            let _ = job.thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn folder_handoff_uses_matching_private_paths_and_only_available_tools() {
        let tmp = tempfile::tempdir().unwrap();
        let tools = tmp.path().join("Tools & utilities");
        let root = tmp.path().join("A game $(sample)");
        let relative = Path::new("bin/Example.exe");
        let exe = root.join(relative);
        let workspace = tmp.path().join("Private projects");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::create_dir(&tools).unwrap();
        let bytes = sledgehammer_scan::testing::call_graph_game().file;
        std::fs::write(&exe, &bytes).unwrap();
        let tool = |name| {
            tools.join(format!(
                "sledgehammer-{name}{}",
                std::env::consts::EXE_SUFFIX
            ))
        };
        let make = || FolderHandoff::new(&root, &exe, &tools, &workspace);
        assert!(make().is_none());
        std::fs::write(tool("discover"), []).unwrap();
        assert!(make().is_none());
        std::fs::write(tool("mcp"), []).unwrap();
        let standalone = make().unwrap();
        assert!(standalone.prompt.is_none() && standalone.config.is_some());
        std::fs::write(tool("autopilot"), []).unwrap();
        let mut handoff = make().unwrap();
        assert!(!handoff.local_context);
        let prompt = handoff.active_prompt().unwrap();
        let argv: serde_json::Value = serde_json::from_str(prompt.lines().nth(1).unwrap()).unwrap();
        let config: serde_json::Value =
            serde_json::from_str(handoff.active_config().unwrap()).unwrap();
        assert_eq!(
            argv,
            serde_json::json!([
                tool("discover"),
                "game",
                root,
                "--exe",
                relative,
                "--workspace",
                workspace
            ])
        );
        assert_eq!(
            config,
            serde_json::json!({"command": tool("mcp"), "args": ["--game-dir", root, "--exe", relative, "--workspace", workspace]})
        );
        for required in [
            "redacted",
            "next_goals",
            "verify",
            "judge",
            "owner",
            "raw binaries",
        ] {
            assert!(prompt.contains(required));
        }
        handoff.local_context = true;
        let local_prompt = handoff.active_prompt().unwrap();
        let local_argv: serde_json::Value =
            serde_json::from_str(local_prompt.lines().nth(1).unwrap()).unwrap();
        let local_config: serde_json::Value =
            serde_json::from_str(handoff.active_config().unwrap()).unwrap();
        assert_eq!(
            local_argv,
            serde_json::json!([
                tool("discover"),
                "game",
                root,
                "--exe",
                relative,
                "--workspace",
                workspace,
                "--local-context"
            ])
        );
        assert_eq!(
            local_config,
            serde_json::json!({"command": tool("mcp"), "args": ["--game-dir", root, "--exe", relative, "--workspace", workspace, "--local-context"]})
        );
        assert!(local_prompt.contains("Local dev context is ON"));
        assert!(local_prompt.contains("decompile_target"));
        handoff.local_context = false;
        assert!(FolderHandoff::new(&root, &exe, &tools, &root.join("output")).is_none());
        assert!(FolderHandoff::new(
            &root,
            &root.join("bin/../bin/Example.exe"),
            &tools,
            &workspace
        )
        .is_none());
        assert!(!workspace.exists());
        let ctx = Context::default();
        ctx.enable_accesskit();
        let tree = ctx
            .run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| handoff.ui(ui));
            })
            .platform_output
            .accesskit_update
            .unwrap();
        for label in [
            "Copy AI prompt",
            "Copy MCP config",
            "Include local strings & RTTI (--local-context)",
        ] {
            assert!(tree
                .nodes
                .iter()
                .any(|(_, node)| node.label() == Some(label)));
        }
    }

    #[test]
    fn guided_metadata_is_private_until_expanded_and_only_custom_is_editable() {
        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut form = Form {
            profile: Some(crate::profiles::Profile {
                pins: Some(["a".repeat(64), "b".repeat(64)]),
                ..Default::default()
            }),
            directions: "private/location/directions.json".into(),
            pack: "private/location/pack.json".into(),
            ..Default::default()
        };
        let render = |form: &mut Form| {
            ctx.run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    assert!(!form.framework_files(ui));
                });
            })
            .platform_output
            .accesskit_update
            .unwrap()
        };
        let closed = render(&mut form);
        assert!(closed.nodes.iter().all(|(_, n)| [n.value(), n.label()]
            .into_iter()
            .flatten()
            .all(|v| !v.contains("private/location"))));
        ctx.memory_mut(|m| m.set_everything_is_visible(true));
        let expanded = render(&mut form);
        for value in [&form.directions, &form.pack] {
            assert!(expanded
                .nodes
                .iter()
                .any(|(_, n)| n.value() == Some(value.as_str())));
        }
        assert!(expanded
            .nodes
            .iter()
            .any(|(_, n)| n.label() == Some("Copy engine pack path")));
        let edits = |tree: &egui::accesskit::TreeUpdate| {
            tree.nodes
                .iter()
                .filter(|(_, n)| n.role() == egui::accesskit::Role::TextInput)
                .count()
        };
        assert_eq!(edits(&expanded), 0);
        form.profile.as_mut().unwrap().pins = None;
        let disk = render(&mut form);
        assert_eq!(edits(&disk), 0);
        assert!(disk.nodes.iter().any(|(_, n)| n
            .value()
            .is_some_and(|v| v.contains("declares no framework metadata"))));
        form.profile = None;
        assert_eq!(edits(&render(&mut form)), 2);
    }

    #[test]
    fn unreadable_goals_are_reported_and_left_alone() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = crate::fixture::fixture(temp.path(), 0);
        let form = Form {
            root: temp.path().join("source").display().to_string(),
            out: project.display().to_string(),
            resume: true,
            ..Default::default()
        };
        let stop = AtomicBool::new(false);
        let mut o = form.options().unwrap();
        setup::preflight(&form, &mut o).unwrap();
        let healthy = execute(&o, &stop, |_| {}).unwrap();
        assert!(!healthy.summary.contains("Goals not updated"));

        let request = crate::data::Request::open(project.clone());
        let goals = project.join(sledgehammer_discover::goals::GOALS_FILENAME);
        assert!(crate::data::load(&request).unwrap().goals.is_some());
        std::fs::write(&goals, b"{ cut short").unwrap();
        let mut o = form.options().unwrap();
        setup::preflight(&form, &mut o).unwrap();
        let damaged = execute(&o, &stop, |_| {}).unwrap();
        assert!(damaged.summary.contains("Goals not updated"));
        assert_eq!(std::fs::read(&goals).unwrap(), b"{ cut short");
        let snapshot = crate::data::load(&request).unwrap();
        assert!(snapshot.goals.is_none() && snapshot.goals_problem.is_some());

        std::fs::remove_file(&goals).unwrap();
        assert!(crate::data::load(&request).unwrap().goals_problem.is_none());
    }

    #[test]
    fn cancel_then_resume_preserves_report_and_releases_writer() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = crate::fixture::fixture(temp.path(), 0);
        let entry = project.join("report.html");
        let root = temp.path().join("source");
        let form = Form {
            root: root.display().to_string(),
            out: project.display().to_string(),
            resume: true,
            ..Default::default()
        };
        let stop = AtomicBool::new(false);
        let mut o = form.options().unwrap();
        setup::preflight(&form, &mut o).unwrap();
        execute(&o, &stop, |_| {}).unwrap();
        let before = std::fs::read(&entry).unwrap();
        std::fs::write(root.join("added.unknown"), b"new inventory entry").unwrap();
        let mut o = form.options().unwrap();
        setup::preflight(&form, &mut o).unwrap();
        assert!(execute(&o, &stop, |s| {
            if s == Stage::Publishing {
                stop.store(true, Ordering::Release);
            }
        })
        .is_err());
        assert_eq!(std::fs::read(&entry).unwrap(), before);
        assert!(!project.join(".writer.lock").exists());
        stop.store(false, Ordering::Release);
        let changed = sledgehammer_discover::project::Project::open(&project).unwrap();
        assert!(crate::data::manifest(&project, &changed)
            .unwrap_err()
            .contains("Stale report"));
        let stale = crate::data::load(&crate::data::Request::open(project.clone())).unwrap();
        assert!(matches!(
            stale.report,
            crate::data::ResultReport::Invalid(_)
        ));
        let mut corrupt = before.clone();
        let end = corrupt.windows(4).rposition(|w| w == b" -->").unwrap();
        corrupt[end - 1] = b'x';
        std::fs::write(&entry, corrupt).unwrap();
        assert!(setup::preflight(&form, &mut form.options().unwrap())
            .unwrap_err()
            .contains("digest mismatch"));
        std::fs::write(&entry, before).unwrap();
        let mut o = form.options().unwrap();
        setup::preflight(&form, &mut o).unwrap();
        let mut stages = Vec::new();
        execute(&o, &stop, |s| stages.push(s)).unwrap();
        let snapshot = crate::data::load(&crate::data::Request::open(project.clone())).unwrap();
        assert!(
            matches!(snapshot.report,crate::data::ResultReport::Current{offline_run:Some(ref stages),..} if stages.contains("index") && stages.contains("publish"))
        );
        assert_eq!(
            stages,
            [
                Stage::Indexing,
                Stage::Import,
                Stage::ComparisonReview,
                Stage::Publishing,
                Stage::Done
            ]
        );
        assert!(!project.join(".writer.lock").exists());
    }
    #[test]
    fn editing_guided_file_keeps_manual_context_and_advanced_inputs() {
        let mut form = Form {
            profile: Some(crate::profiles::Profile {
                exe: "Demo.exe".into(),
                ..Default::default()
            }),
            exe_only: true,
            exe: "new/Demo.exe".into(),
            root: "old".into(),
            size: Some(10),
            resume: true,
            directions: "manual/demo.json".into(),
            pack: "manual/engine.json".into(),
            recordings: "captures".into(),
            differential: "training.json".into(),
            comparison: "comparison.json".into(),
            ..Default::default()
        };
        form.guided_file_changed(None);
        assert_eq!(form.root, "new");
        assert!(!form.resume && form.size.is_none());
        assert_eq!(form.directions, "manual/demo.json");
        assert_eq!(form.pack, "manual/engine.json");
        assert_eq!(form.recordings, "captures");
        assert_eq!(form.differential, "training.json");
        assert_eq!(form.comparison, "comparison.json");
    }

    #[test]
    fn reject_overlapping_and_incomplete_inputs() {
        let mut form = Form {
            root: "input".into(),
            out: "input/project".into(),
            ..Default::default()
        };
        assert!(form.options().is_err());
        form.out = "project".into();
        form.review = "review".into();
        assert!(form.options().is_err());
        form.selection = "selection".into();
        form.comparison = "comparison".into();
        assert!(form.options().is_err());
        form.recordings = "recordings".into();
        let o = form.options().unwrap();
        assert!(o.investigator.is_none() && !o.local_model && !o.resume);
    }

    #[test]
    fn hybrid_harvest_preflight_execute_load_and_ui_gating() {
        let fx = sledgehammer_scan::testing::call_graph_game();
        let decrypted = sledgehammer_scan::PeImage::from_file_bytes(&fx.file).unwrap();
        let mut packed = fx.file.clone();
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        for sec in decrypted.sections() {
            if sec.name == ".text" || sec.name == ".rdata" {
                let start = sec.raw_offset as usize;
                let end = start + sec.raw_size as usize;
                for b in &mut packed[start..end] {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *b = (state & 0xFF) as u8;
                }
            }
        }
        let packed_sha = sledgehammer_discover::naming::file_sha256(&packed);
        let tmp = tempfile::tempdir().unwrap();
        let install = tmp.path().join("install");
        let project = tmp.path().join("project");
        std::fs::create_dir(&install).unwrap();
        let exe_path = install.join("Packed.exe");
        std::fs::write(&exe_path, &packed).unwrap();

        let harvest = sledgehammer_discover::live::harvest_image(
            &decrypted,
            &packed_sha,
            "in-process, 1 pass(es), 5 s after first frame",
        );
        let harvest_path = tmp.path().join("harvest.json");
        std::fs::write(&harvest_path, serde_json::to_vec(&harvest).unwrap()).unwrap();

        let wrong_harvest = sledgehammer_discover::live::harvest_image(
            &decrypted,
            &sledgehammer_discover::naming::file_sha256(&fx.file),
            "wrong build",
        );
        let wrong_path = tmp.path().join("wrong.json");
        std::fs::write(&wrong_path, serde_json::to_vec(&wrong_harvest).unwrap()).unwrap();

        let live_reg = sledgehammer_discover::live_registry::LiveRegistriesReport {
            schema: sledgehammer_discover::live_registry::LIVE_REGISTRIES_SCHEMA.to_owned(),
            build: packed_sha,
            scan: sledgehammer_discover::live_registry::RegistryScan {
                objects: 4,
                vtables: 1,
                truncated: false,
                groups: vec![sledgehammer_discover::live_registry::DescriptorGroup {
                    vtable: 0x3000,
                    class: Some("ScriptDescriptor".to_owned()),
                    objects: 4,
                    name_field: 8,
                    value_field: 16,
                    value_kind: sledgehammer_discover::live_registry::ValueKind::Function,
                    grade: "registry_name".to_owned(),
                    entries: vec![sledgehammer_discover::live_registry::RegistryEntry {
                        name: "RuntimeSpawnActor".to_owned(),
                        value: u64::from(fx.f[9]),
                        object: 0x2000_0000,
                    }],
                }],
                rejected: Vec::new(),
            },
        };
        let reg_path = tmp.path().join("live-registries.json");
        std::fs::write(&reg_path, serde_json::to_vec(&live_reg).unwrap()).unwrap();

        // 1. Mismatched harvest build fails preflight cleanly before creating output.
        let mut form = Form {
            exe_only: true,
            exe: exe_path.display().to_string(),
            out: project.display().to_string(),
            harvest: wrong_path.display().to_string(),
            ..Default::default()
        };
        assert!(setup::preflight(&form, &mut form.options().unwrap())
            .unwrap_err()
            .contains("does not match this executable build"));
        assert!(!project.exists());

        // 2. Valid harvest + live registries runs end-to-end and surfaces in Desktop Overview.
        form.harvest = harvest_path.display().to_string();
        form.live_registries = reg_path.display().to_string();
        let mut opts = form.options().unwrap();
        setup::preflight(&form, &mut opts).unwrap();
        let stop = AtomicBool::new(false);
        let done = execute(&opts, &stop, |_| {}).unwrap();
        assert!(done.summary.contains("Hybrid (disk + harvest)"));
        let snapshot = crate::data::load(&crate::data::Request::open(project)).unwrap();
        assert!(snapshot.overview.hybrid_harvest);
        assert_eq!(snapshot.overview.live_registry_entries, 1);
        assert!(snapshot.overview.classes > 0);
        assert!(snapshot.overview.registries >= 8);

        // 3. Engine pack declaring refuse_discovery_probes blocks preflight AND hides copy button in Step 1 UI.
        std::fs::write(install.join("guard.marker"), b"ok").unwrap();
        let packs_dir = tmp.path().join("packs");
        std::fs::create_dir(&packs_dir).unwrap();
        let pack_path = packs_dir.join("guard-pack.json");
        std::fs::write(
            &pack_path,
            r#"{"schema":"sledgehammer.engine-pack/1","id":"guard","version":1,
"maintained_in":"test","recognise":[{"signal":"install_file","suffix":"guard.marker","weight":1}],
"min_recognition":1,"sources":[],"hashes":[],"recipes":[],
"hazards":[{"id":"no-probe","titles":["packed"],"effect":"refuse_discovery_probes","reason":"policy","origin":"own"}],
"titles":[{"id":"packed","exe":"Packed.exe","role":"target","note":"x"}],"oracles":[]}"#,
        )
        .unwrap();
        let mut blocked_form = Form {
            exe_only: true,
            exe: exe_path.display().to_string(),
            out: tmp.path().join("blocked-proj").display().to_string(),
            pack: pack_path.display().to_string(),
            harvest: harvest_path.display().to_string(),
            ..Default::default()
        };
        let mut blocked_opts = blocked_form.options().unwrap();
        assert!(setup::preflight(&blocked_form, &mut blocked_opts)
            .unwrap_err()
            .contains("no-probe"));

        blocked_form.refresh_exe_inspection(Some(&packed));
        assert!(blocked_form.harvest_hazards.refusal.is_some());
        assert!(blocked_form.options().is_err());

        let ctx = Context::default();
        ctx.enable_accesskit();
        let mut runner = Runner::default();
        runner.visible = true;
        runner.form = blocked_form;
        let tree = ctx
            .run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = runner.ui(ui, Path::new(""));
                });
            })
            .platform_output
            .accesskit_update
            .unwrap();
        assert!(tree.nodes.iter().any(|(_, n)| n
            .value()
            .is_some_and(|v| v.contains("disabled by engine-pack hazard"))));
        assert!(!tree
            .nodes
            .iter()
            .any(|(_, n)| n.label() == Some("Copy single-boot harvest command")));
    }
}
