//! Project summary and direct navigation through the saved investigation index.
use super::*;

pub(super) fn count(n: usize) -> String {
    let digits = n.to_string();
    let mut text = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(c);
    }
    text
}

fn metrics(ui: &mut Ui, items: [(&str, usize); 3]) {
    ui.columns(3, |cols| {
        for (col, (label, n)) in cols.iter_mut().zip(items) {
            Frame::new()
                .inner_margin(10)
                .corner_radius(7.)
                .fill(CANVAS)
                .show(col, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 3.;
                    ui.label(RichText::new(label).font(semibold(ui, 13.)).color(DIM));
                    ui.add(
                        egui::Label::new(
                            RichText::new(count(n)).font(semibold(ui, 25.)).color(INK),
                        )
                        .truncate(),
                    )
                    .on_hover_text(count(n));
                });
        }
    });
}

fn file_summary(s: &Snapshot) -> String {
    let noun = if s.sources == 1 { "file" } else { "files" };
    let mut text = format!(
        "{} source {noun}   ·   {} indexed",
        count(s.sources),
        count(s.indexed)
    );
    if s.missing > 0 {
        text.push_str(&format!("   ·   {} skipped or failed", count(s.missing)));
    }
    text
}

pub(super) fn overview(ui: &mut Ui, s: &Snapshot, root: &std::path::Path) -> Option<View> {
    let mut next = None;
    let summary = &s.overview;
    let current = matches!(s.report, ResultReport::Current { .. });
    let (status, color) = match &s.report {
        ResultReport::Missing => ("Index only", DIM),
        ResultReport::Invalid(_) => ("Report unavailable", WARNING),
        ResultReport::Current { partial: true, .. } => ("Partial report", WARNING),
        ResultReport::Current { .. } => ("Manifest verified", ACCENT),
    };
    ui.horizontal_wrapped(|ui| {
        Frame::new()
            .inner_margin(Margin::symmetric(9, 4))
            .corner_radius(5.)
            .fill(if color == WARNING {
                Color32::from_rgb(255, 240, 220)
            } else if color == ACCENT {
                TINT
            } else {
                CANVAS
            })
            .show(ui, |ui| {
                ui.label(RichText::new(status).size(13.).strong().color(color));
            });
        muted(ui, &file_summary(s));
    });
    match &s.report {
        ResultReport::Missing => muted(
            ui,
            "Search the saved index now. Resume in Project setup to publish a report.",
        ),
        ResultReport::Invalid(e) => {
            ui.colored_label(WARNING, e);
        }
        ResultReport::Current { warning, .. } => {
            if !warning.is_empty() {
                ui.colored_label(WARNING, warning);
            }
            metrics(
                ui,
                [
                    ("Candidate functions", summary.functions),
                    ("Verified recordings", summary.sessions),
                    ("Investigation queue", summary.locations),
                ],
            );
        }
    }
    let (action, view, why) = if summary.locations > 0 {
        (
            "Review investigations",
            View::Investigate,
            "Start with a sampled location and compare the activity across recordings.",
        )
    } else if s.observations {
        (
            "Explore evidence",
            View::Evidence,
            "Typed observations are available. Look up a key to review its sources and context.",
        )
    } else {
        (
            "Name search",
            View::Search,
            "Look up a known function name or part of an alias in the saved index.",
        )
    };
    Frame::new()
        .fill(Color32::from_rgb(247, 250, 253))
        .stroke(egui::Stroke::new(1_f32, LINE))
        .inner_margin(14)
        .corner_radius(8.)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Where to start")
                    .font(semibold(ui, 17.))
                    .color(INK),
            );
            ui.label(why);
            ui.horizontal_wrapped(|ui| {
                if primary(ui, action).clicked() {
                    next = Some(view);
                }
                if view != View::Search && ui.button("Name search").clicked() {
                    next = Some(View::Search);
                }
                if s.observations && view != View::Evidence && ui.button("Evidence").clicked() {
                    next = Some(View::Evidence);
                }
                if let Some(p) = check_profile(s) {
                    if ui.button(format!("{} check", p.framework_name)).clicked() {
                        next = Some(View::Check);
                    }
                }
            });
        });
    if summary.sessions == 0 {
        muted(ui,"To investigate activity, select a Recordings folder under Advanced inputs in Project setup, then resume.");
    } else if !s.observations {
        muted(ui,"In Project setup, add Observations under Advanced inputs. Keep the original Recordings folder selected when you resume.");
    } else if summary.locations == 0 {
        muted(ui,"These recordings have no queued locations. Review the imported observations in Evidence.");
    }
    if s.missing > 0 && ui.button("Review saved jobs").clicked() {
        next = Some(View::Jobs);
    }
    if let Some(profile) = &s.profile {
        let kind = if summary.has_profile {
            "Matched framework metadata"
        } else {
            "Matched profile"
        };
        muted(
            ui,
            &format!(
                "{kind} · {} · {} ({})",
                profile.framework_name, profile.title, profile.slug
            ),
        );
    } else if summary.has_profile || s.recorded_framework.is_some() {
        muted(
            ui,
            "This report remains readable. Install its matching profile to use framework tools.",
        );
        if let Some((framework, profile)) = &s.recorded_framework {
            muted(
                ui,
                &format!("Recorded IDs · Framework {framework} · Profile {profile}"),
            );
        }
    }
    ui.separator();
    ui.collapsing("Project paths, build and revision", |ui| {
        if let Some((framework, profile)) = &s.recorded_framework {
            ui.monospace(format!("Framework   {framework}\nProfile   {profile}"));
        }
        ui.label(root.display().to_string());
        ui.horizontal_wrapped(|ui| {
            if ui.button("Copy path").clicked() {
                ui.ctx().copy_text(root.display().to_string());
            }
            if current && ui.button("Copy report path").clicked() {
                ui.ctx()
                    .copy_text(root.join("report.html").display().to_string());
            }
        });
        for (label, hash) in [("Build", &s.build), ("Revision", &s.revision)] {
            ui.monospace(format!("{label}   {hash}"));
            if ui
                .button(format!("Copy {}", label.to_lowercase()))
                .clicked()
            {
                ui.ctx().copy_text(hash.clone());
            }
        }
        if let ResultReport::Current {
            digest,
            mode,
            records,
            offline_run,
            ..
        } = &s.report
        {
            ui.label(format!("Report mode   {mode}   ·   Records   {records}"));
            ui.monospace(format!("Manifest   {digest}"));
            if let Some(stages) = offline_run {
                ui.monospace(stages);
            }
        }
    });
    next
}

#[derive(Default)]
pub(super) struct Investigation {
    pub page: String,
    pub resume: usize,
    pub selected: usize,
}

// The investigation reader verifies each ID against the main image. Extract
// only its canonical RVA, never the rest of the row or potentially clipped JSON.
pub(super) fn location(row: &str) -> Option<&str> {
    let token = row.split_once("   ·   ").map_or(row, |(value, _)| value);
    let digits = token.strip_prefix("0x")?;
    let rva = u32::from_str_radix(digits, 16).ok()?;
    (format!("0x{rva:X}") == token).then_some(token)
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_canonical_main_locations_are_actionable() {
        assert_eq!(super::location("0x1AB   ·   2 hits"), Some("0x1AB"));
        for bad in [
            "file/0x10",
            "a+0x10",
            "0x123456789",
            "0x2\nprivate",
            "0x002",
            "0x-1",
            "0x1a",
        ] {
            assert!(super::location(&format!("{bad}   ·   2 hits")).is_none());
        }
    }
}
