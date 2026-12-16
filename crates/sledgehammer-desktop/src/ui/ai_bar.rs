//! Guided Mode AI Assistant bar (PR 7).
//!
//! Supports both zero-config offline CLI agents (`Copy CLI Prompt`) and connected MCP clients
//! (`Claude`, `Codex`, `Antigravity` via `sledgehammer-mcp --goals-project`), with:
//! - Default `Local Names ON` + provider-sharing notice and 1-click `Redact` (`--redact`) toggle.
//! - Explicit `Offline Discovery` (default) vs. opt-in `Live Guided Session` switch that honors
//!   engine-pack `refuse_discovery_probes` / `refuse_all` hazards automatically.
//! - Distinct `Pause Input` (`play_stop`) vs. confirmed `End Session` (`end`) live controls.
//! - Live MCP tool activity status link backed by [`super::activity::Monitor`].

use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, Frame, Margin, RichText, Ui};
use serde_json::{json, Value};
use sledgehammer_discover::{
    engine_pack::pack::{Effect, Pack},
    goals_ops::render_agent_prompt,
    offline::read_private_input,
};

use super::{
    muted, primary, project_input, semibold, ACCENT, CANVAS, DIM, INK, LINE, TEAL, TINT, WARNING,
};
use crate::{data::Snapshot, runner::setup};

/// Default Windows named pipe opened by `sledgehammer-recorder` in live sessions.
pub const DEFAULT_LIVE_PIPE: &str = "sledgehammer-live";

/// Supported external AI clients for 1-click MCP configuration snippets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AiClient {
    #[default]
    Claude,
    Codex,
    Antigravity,
}

impl AiClient {
    pub const ALL: [(Self, &'static str); 3] = [
        (Self::Claude, "Claude"),
        (Self::Codex, "Codex"),
        (Self::Antigravity, "Antigravity"),
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub const fn install_hint(self) -> &'static str {
        match self {
            Self::Claude => "Paste into your project's .mcp.json (or Claude Code MCP settings).",
            Self::Codex => "Paste into ~/.codex/config.toml (or your Codex workspace config).",
            Self::Antigravity => "Paste into your Antigravity MCP servers configuration.",
        }
    }
}

/// Active AI capability boundary for the open project.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AiMode {
    #[default]
    Offline,
    LiveGuided,
}

/// Live named-pipe status observed from the attached recorder session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LiveStatus {
    #[default]
    NotChecked,
    Connected {
        build_short: Option<String>,
    },
    InputPaused,
    SessionEnded,
    Notice(String),
}

/// Action emitted by [`AiAssistantBar`] for [`super::goals::GuidedState`] / [`super::Desktop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiBarAction {
    OpenActivity,
}

/// Injectable pipe transport for deterministic unit testing of `Pause Input` vs `End Session`.
pub type LiveTransport = Box<dyn Fn(&str, &Value) -> Result<Value, String>>;

/// Options used to build a deterministic `sledgehammer-mcp --goals-project` client snippet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpSnippetOptions {
    pub mcp_command: String,
    pub project_dir: PathBuf,
    pub exe_path: Option<PathBuf>,
    pub redact: bool,
    pub live: bool,
    pub live_pipe: Option<String>,
    pub pack_path: Option<PathBuf>,
    pub directions_path: Option<PathBuf>,
    pub desktop_activity: bool,
}

/// State for the Guided Mode AI Assistant bar rendered inside Step 3 (`Goals Board`).
pub struct AiAssistantBar {
    pub client: AiClient,
    pub mode: AiMode,
    pub redact: bool,
    pub desktop_activity: bool,
    pub show_mcp_panel: bool,
    pub show_prompt_preview: bool,
    pub privacy_notice_dismissed: bool,
    pub live_pipe: String,
    pub live_status: LiveStatus,
    pub confirm_end_session: bool,
    pub feedback: Option<Result<String, String>>,
    transport: LiveTransport,
}

impl Default for AiAssistantBar {
    fn default() -> Self {
        Self {
            client: AiClient::Claude,
            mode: AiMode::Offline,
            redact: false,
            desktop_activity: true,
            show_mcp_panel: false,
            show_prompt_preview: false,
            privacy_notice_dismissed: false,
            live_pipe: DEFAULT_LIVE_PIPE.to_owned(),
            live_status: LiveStatus::NotChecked,
            confirm_end_session: false,
            feedback: None,
            transport: Box::new(send_live_pipe_command),
        }
    }
}

impl AiAssistantBar {
    /// Resets transient per-project state when switching to a different project root.
    pub fn reset_for_project(&mut self) {
        self.mode = AiMode::Offline;
        self.live_status = LiveStatus::NotChecked;
        self.confirm_end_session = false;
        self.feedback = None;
    }

    #[cfg(test)]
    pub(crate) fn set_transport(&mut self, transport: LiveTransport) {
        self.transport = transport;
    }

    /// Renders the compact AI Assistant bar and optional expandable panels inside Step 3.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        root: &Path,
        snapshot: &Snapshot,
        exe_input: &str,
        activity_status: Option<&str>,
        synthetic: bool,
    ) -> Option<AiBarAction> {
        let mut action = None;
        let live_refusal = check_live_probe_refusal(snapshot, exe_input);
        if live_refusal.is_some() && self.mode == AiMode::LiveGuided {
            self.mode = AiMode::Offline;
            self.confirm_end_session = false;
        }

        Frame::new()
            .fill(Color32::from_rgb(245, 249, 252))
            .stroke(egui::Stroke::new(1_f32, LINE))
            .corner_radius(8.)
            .inner_margin(12)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                // Row 1: Title, active capability badge, and right-aligned live MCP activity link.
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("AI Assistant")
                            .font(semibold(ui, 15.))
                            .color(INK),
                    );
                    let (mode_label, mode_color) = match self.mode {
                        AiMode::Offline => ("Offline Discovery", ACCENT),
                        AiMode::LiveGuided => ("Live Guided Session", TEAL),
                    };
                    badge(ui, mode_label, mode_color);
                    if let Some(status) = activity_status {
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if ui
                                    .button(format!("Activity: {status}"))
                                    .on_hover_text(
                                        "Inspect live MCP tool activity without leaving the Goals Board",
                                    )
                                    .clicked()
                                {
                                    action = Some(AiBarAction::OpenActivity);
                                }
                            },
                        );
                    }
                });

                // Row 2: Zero-config CLI prompt, MCP/Live drawer toggle, and Redact toggle.
                ui.horizontal_wrapped(|ui| {
                    if !synthetic && primary(ui, "Copy CLI Prompt").clicked() {
                        let prompt = build_cli_prompt(root, exe_input, self.redact);
                        ui.ctx().copy_text(prompt);
                        self.feedback = Some(Ok(format!(
                            "Copied zero-config CLI prompt to clipboard (Redact: {}). Paste into Claude Code, Codex, or Antigravity.",
                            if self.redact { "ON" } else { "OFF" }
                        )));
                    }

                    if !synthetic
                        && ui
                            .selectable_label(self.show_prompt_preview, "Preview prompt")
                            .clicked()
                    {
                        self.show_prompt_preview = !self.show_prompt_preview;
                    }

                    if !synthetic
                        && ui
                            .selectable_label(self.show_mcp_panel, "MCP & Live Mode")
                            .clicked()
                    {
                        self.show_mcp_panel = !self.show_mcp_panel;
                    }

                    let privacy_label = if self.redact {
                        "Redact ON"
                    } else {
                        "Local Names ON"
                    };
                    if ui
                        .selectable_label(self.redact, privacy_label)
                        .on_hover_text(
                            "Toggle --redact to mask game strings, RTTI class names, and registry names in CLI/MCP output.",
                        )
                        .clicked()
                    {
                        self.redact = !self.redact;
                        self.feedback = Some(Ok(if self.redact {
                            "Redacted mode enabled (--redact): game strings and names will be masked."
                                .into()
                        } else {
                            "Local Names ON: project strings, RTTI, and registry names included for local dev sessions."
                                .into()
                        }));
                    }
                });

                // Provider-sharing notice (visible when Local Names ON unless explicitly dismissed).
                if !self.redact && !self.privacy_notice_dismissed {
                    ui.add_space(4.);
                    Frame::new()
                        .fill(Color32::from_rgb(255, 250, 238))
                        .stroke(egui::Stroke::new(1_f32, Color32::from_rgb(218, 188, 130)))
                        .corner_radius(6.)
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(
                                        "Local dev context is ON: cloud AI clients send CLI/MCP responses (project strings, RTTI & registry names) to their model provider. Toggle Redact for counts & citations only. Raw EXE bytes, disassembly, answer keys, and recordings are always blocked.",
                                    )
                                    .size(13.)
                                    .color(INK),
                                );
                                if ui.small_button("Dismiss notice").clicked() {
                                    self.privacy_notice_dismissed = true;
                                }
                            });
                        });
                }

                if let Some(msg) = &self.feedback {
                    ui.add_space(4.);
                    match msg {
                        Ok(ok) => {
                            ui.colored_label(ACCENT, ok);
                        }
                        Err(err) => {
                            ui.colored_label(WARNING, err);
                        }
                    }
                }

                // Expandable zero-config CLI prompt preview.
                if self.show_prompt_preview && !synthetic {
                    ui.add_space(6.);
                    let prompt = build_cli_prompt(root, exe_input, self.redact);
                    Frame::new()
                        .fill(Color32::WHITE)
                        .stroke(egui::Stroke::new(1_f32, LINE))
                        .corner_radius(6.)
                        .inner_margin(10)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Zero-config CLI prompt preview")
                                        .font(semibold(ui, 14.)),
                                );
                                if ui.button("Copy prompt").clicked() {
                                    ui.ctx().copy_text(prompt.clone());
                                    self.feedback =
                                        Some(Ok("Copied CLI prompt to clipboard.".into()));
                                }
                            });
                            egui::ScrollArea::vertical()
                                .id_salt("ai-cli-prompt-preview")
                                .max_height(150.)
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(RichText::new(&prompt).monospace().size(12.))
                                            .wrap(),
                                    );
                                });
                        });
                }

                // Expandable MCP Config + Offline vs. Live Guided Session controls.
                if self.show_mcp_panel && !synthetic {
                    ui.add_space(6.);
                    ui.separator();

                    // Capability mode switch (Offline Discovery vs. opt-in Live Guided Session).
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Session mode").font(semibold(ui, 14.)));
                        if ui
                            .selectable_label(self.mode == AiMode::Offline, "Offline Discovery")
                            .clicked()
                        {
                            self.mode = AiMode::Offline;
                            self.confirm_end_session = false;
                        }
                        let live_allowed = live_refusal.is_none();
                        let live_resp = ui.add_enabled(
                            live_allowed,
                            egui::Button::new("Live Guided Session (opt-in)")
                                .selected(self.mode == AiMode::LiveGuided),
                        );
                        if live_resp.clicked() && live_allowed {
                            self.mode = AiMode::LiveGuided;
                        }
                    });

                    if let Some(reason) = &live_refusal {
                        ui.colored_label(WARNING, reason);
                    }

                    // Live Guided Session controls: distinct Pause Input vs confirmed End Session.
                    if self.mode == AiMode::LiveGuided && live_refusal.is_none() {
                        self.show_live_controls(ui);
                    }

                    ui.add_space(6.);
                    // 1-click MCP config generator for Claude / Codex / Antigravity.
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("MCP client").font(semibold(ui, 14.)));
                        for (client, label) in AiClient::ALL {
                            ui.selectable_value(&mut self.client, client, label);
                        }
                        ui.checkbox(&mut self.desktop_activity, "Show tool activity in Desktop");
                    });

                    let opts = self.snippet_options(root, snapshot, exe_input);
                    match build_goals_mcp_config(self.client, &opts) {
                        Ok(config) => {
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("Copy MCP config").clicked() {
                                    ui.ctx().copy_text(config.clone());
                                    self.feedback = Some(Ok(format!(
                                        "Copied {} MCP configuration ({}).",
                                        self.client.key(),
                                        if self.mode == AiMode::LiveGuided {
                                            "Live Guided Session"
                                        } else {
                                            "Offline Discovery"
                                        }
                                    )));
                                }
                                muted(ui, self.client.install_hint());
                            });
                            Frame::new()
                                .fill(Color32::WHITE)
                                .stroke(egui::Stroke::new(1_f32, LINE))
                                .corner_radius(6.)
                                .inner_margin(8)
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&config).monospace().size(12.),
                                        )
                                        .wrap(),
                                    );
                                });
                        }
                        Err(e) => {
                            ui.colored_label(WARNING, format!("Cannot build MCP config: {e}"));
                        }
                    }
                }
            });

        action
    }

    fn show_live_controls(&mut self, ui: &mut Ui) {
        ui.add_space(4.);
        Frame::new()
            .fill(Color32::WHITE)
            .stroke(egui::Stroke::new(1_f32, TEAL))
            .corner_radius(6.)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Live Guided Session controls")
                            .font(semibold(ui, 14.))
                            .color(ACCENT),
                    );
                    let (status_txt, status_col) = match &self.live_status {
                        LiveStatus::NotChecked => ("Not checked", DIM),
                        LiveStatus::Connected {
                            build_short: Some(b),
                        } => (b.as_str(), ACCENT),
                        LiveStatus::Connected { build_short: None } => ("Connected", ACCENT),
                        LiveStatus::InputPaused => ("Input paused", Color32::from_rgb(27, 94, 168)),
                        LiveStatus::SessionEnded => ("Session ended", WARNING),
                        LiveStatus::Notice(_) => ("Offline / waiting", WARNING),
                    };
                    badge(ui, status_txt, status_col);
                });
                muted(
                    ui,
                    "Start the game separately with scripts/live-session.ps1. Pause Input stops scripted keys immediately while keeping the game alive; End Session closes the live recording.",
                );
                ui.horizontal_wrapped(|ui| {
                    let pipe_lbl = ui.label("Live pipe");
                    ui.add(
                        project_input(&mut self.live_pipe)
                            .desired_width(210.)
                            .hint_text(DEFAULT_LIVE_PIPE),
                    )
                    .labelled_by(pipe_lbl.id);
                    if ui.button("Check live connection").clicked() {
                        self.confirm_end_session = false;
                        self.check_live_status();
                    }
                });
                if let LiveStatus::Notice(msg) = &self.live_status {
                    muted(ui, msg);
                }

                ui.add_space(4.);
                ui.horizontal_wrapped(|ui| {
                    // Distinct Control 1: Pause Input (safe, reversible — sends play_stop).
                    let pause_btn = egui::Button::new(
                        RichText::new("Pause Input")
                            .font(semibold(ui, 13.))
                            .color(Color32::WHITE),
                    )
                    .fill(Color32::from_rgb(27, 94, 168))
                    .corner_radius(6.);
                    if ui
                        .add(pause_btn)
                        .on_hover_text(
                            "Immediately stops scripted input and releases all held keys. Keeps the game and recording alive.",
                        )
                        .clicked()
                    {
                        self.confirm_end_session = false;
                        self.pause_live_input();
                    }

                    // Distinct Control 2: End Session (irreversible — two-step confirmation -> sends end).
                    if !self.confirm_end_session {
                        let end_btn = egui::Button::new(
                            RichText::new("End Session")
                                .font(semibold(ui, 13.))
                                .color(WARNING),
                        )
                        .fill(Color32::from_rgb(255, 240, 224))
                        .stroke(egui::Stroke::new(1_f32, WARNING))
                        .corner_radius(6.);
                        if ui
                            .add(end_btn)
                            .on_hover_text(
                                "Stops recording, flushes the final trace window, and ends the live session. Requires confirmation.",
                            )
                            .clicked()
                        {
                            self.confirm_end_session = true;
                        }
                    } else {
                        let confirm_btn = egui::Button::new(
                            RichText::new("Confirm End Session")
                                .font(semibold(ui, 13.))
                                .color(Color32::WHITE),
                        )
                        .fill(WARNING)
                        .corner_radius(6.);
                        if ui.add(confirm_btn).clicked() {
                            self.confirm_end_session = false;
                            self.end_live_session();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_end_session = false;
                        }
                    }
                });
            });
    }

    pub fn check_live_status(&mut self) {
        let pipe = self.effective_pipe();
        match (self.transport)(&pipe, &json!({ "cmd": "status" })) {
            Ok(reply) => {
                let build_short = reply
                    .get("exe_sha256")
                    .and_then(Value::as_str)
                    .and_then(|s| s.get(..8))
                    .map(|b| format!("Connected ({b})"));
                self.live_status = LiveStatus::Connected { build_short };
                self.feedback = Some(Ok(format!("Live session reachable on pipe '{pipe}'.")));
            }
            Err(e) => {
                self.live_status = LiveStatus::Notice(e.clone());
                self.feedback = Some(Err(e));
            }
        }
    }

    pub fn pause_live_input(&mut self) {
        let pipe = self.effective_pipe();
        match (self.transport)(&pipe, &json!({ "cmd": "play_stop" })) {
            Ok(_) => {
                self.live_status = LiveStatus::InputPaused;
                self.feedback = Some(Ok(
                    "Sent Pause Input (play_stop): scripted input stopped and keys released. Game session remains open."
                        .into(),
                ));
            }
            Err(e) => {
                self.live_status = LiveStatus::Notice(e.clone());
                self.feedback = Some(Err(format!("Pause Input failed: {e}")));
            }
        }
    }

    pub fn end_live_session(&mut self) {
        let pipe = self.effective_pipe();
        match (self.transport)(&pipe, &json!({ "cmd": "end" })) {
            Ok(_) => {
                self.live_status = LiveStatus::SessionEnded;
                self.mode = AiMode::Offline;
                self.feedback = Some(Ok(
                    "Sent End Session (end): live recording closed and switched back to Offline Discovery."
                        .into(),
                ));
            }
            Err(e) => {
                self.live_status = LiveStatus::Notice(e.clone());
                self.feedback = Some(Err(format!("End Session failed: {e}")));
            }
        }
    }

    fn effective_pipe(&self) -> String {
        let trimmed = self.live_pipe.trim();
        if trimmed.is_empty() {
            DEFAULT_LIVE_PIPE.to_owned()
        } else {
            trimmed.to_owned()
        }
    }

    fn snippet_options(
        &self,
        root: &Path,
        snapshot: &Snapshot,
        exe_input: &str,
    ) -> McpSnippetOptions {
        let exe_trimmed = exe_input.trim().trim_matches('"');
        let exe_path = (!exe_trimmed.is_empty()).then(|| PathBuf::from(exe_trimmed));
        let live_pipe = {
            let p = self.effective_pipe();
            (self.mode == AiMode::LiveGuided && p != DEFAULT_LIVE_PIPE).then_some(p)
        };
        McpSnippetOptions {
            mcp_command: adjacent_tool_command("sledgehammer-mcp"),
            project_dir: std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf()),
            exe_path,
            redact: self.redact,
            live: self.mode == AiMode::LiveGuided,
            live_pipe,
            pack_path: snapshot
                .profile
                .as_ref()
                .and_then(|p| p.engine_pack.clone()),
            directions_path: snapshot.profile.as_ref().and_then(|p| p.directions.clone()),
            desktop_activity: self.desktop_activity,
        }
    }
}

/// Resolves an adjacent sibling binary next to `sledgehammer-desktop`, falling back to its bare name.
pub(crate) fn adjacent_tool_command(base: &str) -> String {
    let bin = format!("{base}{}", std::env::consts::EXE_SUFFIX);
    if let Ok(cur) = std::env::current_exe() {
        let sibling = cur.with_file_name(&bin);
        if sibling.is_file() {
            return sibling.display().to_string();
        }
    }
    bin
}

/// Builds the zero-config offline CLI prompt using the shared `sledgehammer-discover::goals_ops` renderer.
pub(crate) fn build_cli_prompt(root: &Path, exe_input: &str, redact: bool) -> String {
    let abs_root = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
    let exe_trimmed = exe_input.trim().trim_matches('"');
    let exe_path = (!exe_trimmed.is_empty()).then(|| PathBuf::from(exe_trimmed));
    let cli_bin = adjacent_tool_command("sledgehammer-discover");
    render_agent_prompt(&abs_root, exe_path.as_deref(), redact, Some(&cli_bin))
}

/// Builds a client configuration snippet matching `sledgehammer-mcp --goals-project --client-config`.
pub(crate) fn build_goals_mcp_config(
    client: AiClient,
    opts: &McpSnippetOptions,
) -> Result<String, String> {
    if opts.mcp_command.chars().any(char::is_control) {
        return Err("invalid control character in MCP executable path".into());
    }
    let project_str = opts
        .project_dir
        .to_str()
        .ok_or("project path is not valid UTF-8")?;
    let mut cli_args: Vec<String> = vec!["--goals-project".into(), project_str.to_owned()];
    if let Some(ref exe_path) = opts.exe_path {
        let abs = std::path::absolute(exe_path).unwrap_or_else(|_| exe_path.clone());
        cli_args.push("--exe".into());
        cli_args.push(abs.display().to_string());
    }
    if opts.redact {
        cli_args.push("--redact".into());
    }
    if opts.live {
        cli_args.push("--live".into());
        if let Some(ref pipe) = opts.live_pipe {
            validate_pipe_name(pipe)?;
            cli_args.push("--live-pipe".into());
            cli_args.push(pipe.clone());
        }
    }
    if let Some(ref pack) = opts.pack_path {
        let abs = std::path::absolute(pack).unwrap_or_else(|_| pack.clone());
        cli_args.push("--pack".into());
        cli_args.push(abs.display().to_string());
    }
    if let Some(ref dirs) = opts.directions_path {
        let abs = std::path::absolute(dirs).unwrap_or_else(|_| dirs.clone());
        cli_args.push("--directions".into());
        cli_args.push(abs.display().to_string());
    }
    if opts.desktop_activity {
        cli_args.push("--desktop-activity".into());
        cli_args.push(client.key().to_owned());
    }
    if cli_args.iter().any(|a| a.chars().any(char::is_control)) {
        return Err("invalid control character in MCP argument".into());
    }
    let args_json = json!(cli_args);
    let rendered = match client {
        AiClient::Codex => format!(
            "[mcp_servers.sledgehammer_goals]\ncommand = {}\nargs = {args_json}",
            json!(opts.mcp_command)
        ),
        AiClient::Antigravity => json!({
            "mcpServers": {
                "sledgehammer_goals": {
                    "command": opts.mcp_command,
                    "args": args_json
                }
            }
        })
        .to_string(),
        AiClient::Claude => json!({
            "mcpServers": {
                "sledgehammer_goals": {
                    "type": "stdio",
                    "command": opts.mcp_command,
                    "args": args_json
                }
            }
        })
        .to_string(),
    };
    Ok(rendered)
}

/// Checks whether the active profile or detected engine pack refuses live discovery probes for this title.
pub(crate) fn check_live_probe_refusal(snapshot: &Snapshot, exe_input: &str) -> Option<String> {
    if let Some(pack_path) = snapshot
        .profile
        .as_ref()
        .and_then(|p| p.engine_pack.as_ref())
    {
        if let Some(reason) = pack_refuses_exe(pack_path, &snapshot.exe) {
            return Some(reason);
        }
    }
    let exe_trimmed = exe_input.trim().trim_matches('"');
    if !exe_trimmed.is_empty() {
        let exe_path = Path::new(exe_trimmed);
        if exe_path.is_file() {
            if let Some(hint) = setup::detect_engine_hint(exe_path, exe_path.parent()) {
                if hint.refuses_probes {
                    return Some(hint.refusal_note.unwrap_or_else(|| {
                        format!(
                            "Live Guided Session disabled: engine pack '{}' refuses live discovery probes for this title.",
                            hint.label
                        )
                    }));
                }
            }
        }
    }
    None
}

pub(crate) fn pack_refuses_exe(pack_path: &Path, exe_name: &str) -> Option<String> {
    let bytes = read_private_input(pack_path).ok()?;
    let pack = Pack::parse(&bytes).ok()?;
    let matched_title = pack
        .titles
        .iter()
        .find(|t| !t.exe.is_empty() && t.exe.eq_ignore_ascii_case(exe_name));
    let refuses = pack.hazards.iter().any(|h| {
        matches!(h.effect, Effect::RefuseAll | Effect::RefuseDiscoveryProbes)
            && matched_title
                .is_none_or(|t| h.titles.is_empty() || h.titles.iter().any(|id| id == &t.id))
    });
    if refuses {
        Some(format!(
            "Live Guided Session disabled: engine pack '{}' declares live discovery probe refusal for '{}'. Offline Discovery stays available.",
            pack.id, exe_name
        ))
    } else {
        None
    }
}

fn validate_pipe_name(pipe_name: &str) -> Result<(), String> {
    if pipe_name.is_empty()
        || pipe_name.len() > 128
        || !pipe_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("Live pipe name must use only letters, digits, '-', '_', or '.'.".into());
    }
    Ok(())
}

/// Sends a single JSON-line control request to the local live recorder named pipe (Windows).
fn send_live_pipe_command(pipe_name: &str, req: &Value) -> Result<Value, String> {
    validate_pipe_name(pipe_name)?;
    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        use std::io::{BufRead, BufReader, Read, Write};
        let path = format!(r"\\.\pipe\{pipe_name}");
        let mut pipe = OpenOptions::new().read(true).write(true).open(&path).map_err(|e| {
            format!(
                "No live game session detected on {path} ({e}). Launch the game with scripts/live-session.ps1 first."
            )
        })?;
        let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        line.push('\n');
        pipe.write_all(line.as_bytes())
            .and_then(|()| pipe.flush())
            .map_err(|e| format!("Failed sending command to {path}: {e}"))?;
        let mut reply_line = String::new();
        BufReader::new(pipe.take(65_536))
            .read_line(&mut reply_line)
            .map_err(|e| format!("Failed reading reply from {path}: {e}"))?;
        let reply: Value = serde_json::from_str(reply_line.trim())
            .map_err(|e| format!("Malformed reply from live recorder: {e}"))?;
        if reply.get("ok") == Some(&Value::Bool(false)) {
            let reason = reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("live recorder refused command");
            return Err(reason.to_owned());
        }
        Ok(reply)
    }
    #[cfg(not(windows))]
    {
        let _ = req;
        Err(format!(
            "Live named-pipe control ('{pipe_name}') is available on Windows when a live session is running."
        ))
    }
}

fn badge(ui: &mut Ui, label: &str, color: Color32) {
    let fill = if color == WARNING {
        Color32::from_rgb(255, 240, 220)
    } else if color == ACCENT || color == TEAL {
        TINT
    } else {
        CANVAS
    };
    Frame::new()
        .inner_margin(Margin::symmetric(8, 3))
        .corner_radius(5.)
        .fill(fill)
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(12.).strong().color(color));
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn cli_prompt_respects_redact_and_exe_flags() {
        let dir = Path::new("/tmp/sample-project");
        let full = build_cli_prompt(dir, "/tmp/game/Sample.exe", false);
        assert!(full.contains("--project"));
        assert!(full.contains("--exe"));
        assert!(full.contains("Sample.exe"));
        assert!(!full.contains("--redact --json"));

        let redacted = build_cli_prompt(dir, "", true);
        assert!(redacted.contains("--redact"));
        assert!(!redacted.contains("--exe "));
    }

    #[test]
    fn mcp_config_matches_goals_server_contract_for_all_clients() {
        let opts = McpSnippetOptions {
            mcp_command: "C:\\tools\\sledgehammer-mcp.exe".into(),
            project_dir: PathBuf::from("/tmp/proj"),
            exe_path: Some(PathBuf::from("/tmp/Sample.exe")),
            redact: true,
            live: true,
            live_pipe: Some("custom-pipe".into()),
            pack_path: Some(PathBuf::from("/tmp/pack.json")),
            directions_path: Some(PathBuf::from("/tmp/dirs.json")),
            desktop_activity: true,
        };

        let codex = build_goals_mcp_config(AiClient::Codex, &opts).unwrap();
        assert!(codex.starts_with("[mcp_servers.sledgehammer_goals]\ncommand = "));
        assert!(codex.contains("\"--goals-project\""));
        assert!(codex.contains("\"--redact\""));
        assert!(codex.contains("\"--live\""));
        assert!(codex.contains("\"--live-pipe\",\"custom-pipe\""));
        assert!(codex.contains("\"--desktop-activity\",\"codex\""));

        let claude: Value =
            serde_json::from_str(&build_goals_mcp_config(AiClient::Claude, &opts).unwrap())
                .unwrap();
        assert_eq!(claude["mcpServers"]["sledgehammer_goals"]["type"], "stdio");
        let claude_args = claude["mcpServers"]["sledgehammer_goals"]["args"]
            .as_array()
            .unwrap();
        assert!(claude_args.iter().any(|v| v == "--goals-project"));
        assert!(claude_args.iter().any(|v| v == "claude"));

        let agy: Value =
            serde_json::from_str(&build_goals_mcp_config(AiClient::Antigravity, &opts).unwrap())
                .unwrap();
        assert!(agy["mcpServers"]["sledgehammer_goals"]
            .get("type")
            .is_none());
        assert!(agy["mcpServers"]["sledgehammer_goals"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "antigravity"));

        // Rejects control characters and invalid pipe names cleanly.
        let mut bad = opts.clone();
        bad.live_pipe = Some("..\\escape".into());
        assert!(build_goals_mcp_config(AiClient::Claude, &bad).is_err());
    }

    #[test]
    fn pack_refusal_blocks_live_guided_session() {
        let tmp = tempfile::tempdir().unwrap();
        let pack_path = tmp.path().join("guarded.json");
        let json_str = r#"{
  "schema": "sledgehammer.engine-pack/1",
  "id": "guarded-pack",
  "version": 1,
  "maintained_in": "test",
  "recognise": [
    { "signal": "install_extension", "ext": "pak", "min_files": 1, "weight": 1 }
  ],
  "min_recognition": 1,
  "sources": [],
  "hashes": [],
  "recipes": [],
  "titles": [
    { "id": "safe", "exe": "SafeGame.exe", "role": "rehearsal", "note": "safe test title" },
    { "id": "protected", "exe": "ProtectedGame.exe", "role": "rehearsal", "note": "protected test title" }
  ],
  "hazards": [
    {
      "id": "test-guard",
      "titles": ["protected"],
      "effect": "refuse_discovery_probes",
      "reason": "Protected title refuses live discovery probes.",
      "origin": "own"
    }
  ],
  "oracles": []
}"#;
        Pack::parse(json_str.as_bytes()).expect("valid test pack");
        std::fs::write(&pack_path, json_str).unwrap();

        assert!(pack_refuses_exe(&pack_path, "SafeGame.exe").is_none());
        let refusal = pack_refuses_exe(&pack_path, "ProtectedGame.exe")
            .expect("protected title must refuse live probes");
        assert!(refusal.contains("guarded-pack"));
        assert!(refusal.contains("Offline Discovery stays available"));
    }

    #[test]
    fn live_pause_input_and_end_session_send_distinct_pipe_commands() {
        let sent: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let log = sent.clone();

        let mut bar = AiAssistantBar {
            mode: AiMode::LiveGuided,
            ..Default::default()
        };
        bar.set_transport(Box::new(move |pipe, req| {
            let cmd = req["cmd"].as_str().unwrap_or_default().to_owned();
            log.lock().unwrap().push((pipe.to_owned(), cmd.clone()));
            Ok(match cmd.as_str() {
                "status" => json!({ "ok": true, "exe_sha256": "1234567890abcdef" }),
                _ => json!({ "ok": true }),
            })
        }));

        bar.check_live_status();
        assert_eq!(
            bar.live_status,
            LiveStatus::Connected {
                build_short: Some("Connected (12345678)".into())
            }
        );

        // Pause Input sends play_stop and keeps LiveGuided mode active.
        bar.pause_live_input();
        assert_eq!(bar.live_status, LiveStatus::InputPaused);
        assert_eq!(bar.mode, AiMode::LiveGuided);

        // End Session sends end and returns to Offline mode.
        bar.end_live_session();
        assert_eq!(bar.live_status, LiveStatus::SessionEnded);
        assert_eq!(bar.mode, AiMode::Offline);

        let calls = sent.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                (DEFAULT_LIVE_PIPE.to_owned(), "status".to_owned()),
                (DEFAULT_LIVE_PIPE.to_owned(), "play_stop".to_owned()),
                (DEFAULT_LIVE_PIPE.to_owned(), "end".to_owned()),
            ]
        );
    }
}
