//! Explicitly illustrative examples. No local project data enters these views.
use crate::ui::{banner, eyebrow, muted, ACCENT, LINE, TEAL};
use eframe::egui::{self, Color32, RichText, Ui};

#[derive(Default)]
pub struct Demo {
    pub library: bool,
    transition: Transition,
    trial_page: usize,
    show_trials: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Transition {
    #[default]
    Getter,
    Layout,
    Review,
}

impl Demo {
    pub fn show(&mut self, ui: &mut Ui, maintainer: bool) {
        if self.library {
            self.health(ui, maintainer)
        } else {
            self.ledger(ui, maintainer)
        }
    }

    fn health(&mut self, ui: &mut Ui, maintainer: bool) {
        use Transition::{Getter, Layout, Review};
        ui.heading("Health display");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.transition, Getter, "A to B");
            ui.selectable_value(&mut self.transition, Layout, "B to C");
            ui.selectable_value(&mut self.transition, Review, "Re-review C");
        });
        let step = self.transition;
        muted(
            ui,
            match step {
                Getter => "Illustration   /   Game builds A to B",
                Layout => "Illustration   /   Game builds B to C",
                Review => "Illustration   /   Game build C unchanged   /   Library releases C to D",
            },
        );
        ui.add_space(14.);
        let (title,summary)=match (maintainer,step) {
            (false,Getter)=>("Vitals HUD stays compatible","The reader moved. The updated table keeps the two display IDs available."),
            (false,Layout)=>("Vitals HUD stays compatible","Reading still works. Release C holds the writer."),
            (false,Review)=>("Release D restores writing","The game stays on build C. Fresh independent review restores the writer in D. Release C still holds it."),
            (true,Getter)=>("Getter moved into the old setter location","Reusing build A’s table would select the wrong function. Check each ID against build B."),
            (true,Layout)=>("Health field moved","The getter stayed in place. Its layout changed, so the field needs a separate review."),
            (true,Review)=>("Independent review restores health.set","Library release D restores ID 91 on the same game build C. The original C package still holds it."),
        };
        banner(ui, title, summary);
        ui.add_space(16.);
        let getter = match (maintainer, step) {
            (true, Getter) => "RVA 0x1000 to 0x1040",
            (true, _) => "RVA 0x1040 unchanged",
            (false, Getter) => "Moved",
            (false, _) => "Available",
        };
        let field = match (maintainer, step) {
            (true, Getter) => "0x20 unchanged",
            (true, Layout) => "0x20 to 0x28",
            (true, Review) => "0x28 unchanged",
            (false, Layout) => "Moved",
            (false, _) => "Unchanged",
        };
        let writer = match step {
            Getter => "Available",
            Layout => "Held",
            Review => "Held in C, restored in D",
        };
        egui::Grid::new("health-anchors")
            .num_columns(4)
            .min_col_width(44.)
            .spacing([16., 12.])
            .show(ui, |ui| {
                for title in ["Package ID", "Anchor key", "Purpose", "Result"] {
                    ui.strong(title);
                }
                ui.end_row();
                for (id, key, purpose, result) in [
                    ("75", "health.value", "Field offset", field),
                    ("90", "health.get", "Reader", getter),
                    ("91", "health.set", "Writer", writer),
                ] {
                    ui.monospace(id);
                    ui.monospace(key);
                    ui.label(purpose);
                    ui.label(result);
                    ui.end_row();
                }
            });
        ui.add_space(14.);
        ui.separator();
        ui.add_space(8.);
        ui.strong("What is an anchor?");
        ui.label("An anchor tells the locator what to find. The example framework owns these three names. The package assigns their numbers.");
        ui.label(match step{
            Getter=>"The health.get key stays the same when the reader moves on build B.",
            Layout=>"The health.value offset moves on build C. Release C keeps health.set defined but unavailable.",
            Review=>"The three keys stay the same. Release D lifts the hold on health.set without a game update.",
        });
        ui.label("Other games share the locator code and supply their own keys and build data.");
        ui.add_space(12.);
        muted(
            ui,
            "Illustration only. No installed package or external catalog was loaded.",
        );
    }

    fn ledger(&mut self, ui: &mut Ui, maintainer: bool) {
        ui.heading("Which function handles deposits?");
        muted(
            ui,
            "Synthetic Ledger lab   /   Held-out recording   /   30 trials",
        );
        ui.add_space(22.);
        banner(ui,"Only the first candidate separates deposits from controls",
            "It appears in all six deposits and none of the other actions. The rival appears in every trial.");
        ui.add_space(24.);
        eyebrow(ui, "APPEARANCES IN HELD-OUT TRIALS");
        ui.add_space(10.);
        ui.columns(3, |cols| {
            for (i, s) in ["Candidate", "Deposits", "Other actions"]
                .iter()
                .enumerate()
            {
                muted(&mut cols[i], s);
            }
        });
        ui.separator();
        for (candidate, hits) in [("First", 0), ("Rival", 24)] {
            ui.add_space(4.);
            ui.columns(3, |cols| {
                cols[0].strong(candidate);
                for (col, n, total) in [(1, 6, 6), (2, hits, 24)] {
                    let ui = &mut cols[col];
                    ui.horizontal(|ui| {
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2((ui.available_width() - 74.).clamp(35., 170.), 9.),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(rect, 4., LINE);
                        if n > 0 {
                            ui.painter().rect_filled(
                                rect,
                                4.,
                                if col == 1 {
                                    TEAL
                                } else {
                                    Color32::from_rgb(109, 127, 139)
                                },
                            );
                        }
                        ui.label(RichText::new(format!("{n} / {total}")).strong());
                    });
                }
            });
            ui.add_space(4.);
            ui.separator();
        }
        ui.add_space(18.);
        ui.strong("Typed evidence is missing");
        ui.label(if maintainer {"The revision has no typed observations. Check ownership and argument types independently before proposing a binding."} else {"This is a behavioral association. Neither candidate is approved for a native call."});
        ui.add_space(14.);
        if ui
            .selectable_label(
                self.show_trials,
                RichText::new(if self.show_trials {
                    "Hide trial groups"
                } else {
                    "Inspect trial groups"
                })
                .color(ACCENT),
            )
            .clicked()
        {
            self.show_trials = !self.show_trials;
        }
        if self.show_trials {
            let groups = [
                "Deposit",
                "Withdrawal",
                "Balance check",
                "Open menu",
                "Close menu",
            ];
            ui.horizontal_wrapped(|ui| {
                for (i, s) in groups.iter().enumerate() {
                    ui.selectable_value(&mut self.trial_page, i, *s);
                }
            });
            ui.label(if self.trial_page == 0 {
                "6 deposits   ·   First 6/6   ·   Rival 6/6"
            } else {
                "6 controls   ·   First 0/6   ·   Rival 6/6"
            });
            muted(ui, "Illustrative grouping of the 24 synthetic controls.");
        }
    }
}

/// Synthetic data for visual checks. No discovery inputs or installed profiles.
pub fn overview() -> crate::data::Snapshot {
    use crate::data::{Overview, ResultReport, Results, Snapshot};
    Snapshot {
        exe: "LedgerLab.exe".into(),
        sources: 1,
        indexed: 1,
        overview: Overview {
            sessions: 2,
            locations: 11042,
            functions: 34912,
            scoped: true,
            has_profile: true,
            ..Default::default()
        },
        report: ResultReport::Current {
            digest: String::new(),
            mode: "Illustration".into(),
            partial: false,
            warning: String::new(),
            records: 11042,
            comparison: None,
            offline_run: None,
        },
        page: Results {
            total: 1,
            rows: vec![(
                "LedgerLab.exe".into(),
                "Synthetic executable   ·   Indexed".into(),
            )],
            ..Default::default()
        },
        ..Default::default()
    }
}
