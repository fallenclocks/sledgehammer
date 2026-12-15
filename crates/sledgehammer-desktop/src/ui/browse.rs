//! One committed page per active view. Navigation is speculative until the reader replies.
use super::*;
use data::{EvidenceMode, GridRow};
use project::count;
mod controls;
mod detail;
mod paging;
mod table;

#[derive(Default)]
pub(super) struct Workspace {
    tabs: Vec<Tab>,
    pub(super) active: Active,
    pub(super) attempt: Option<Box<Request>>,
    origin: Option<View>,
    focus_query: bool,
}
#[derive(Default)]
pub(super) struct Active {
    pub(super) selected: usize,
    page: String,
    contains: bool,
    mode: EvidenceMode,
    directory: Option<(Request, usize)>,
    restore: bool,
    reveal: bool,
}
struct Tab {
    request: Request,
    draft: String,
    options: crate::imports::Options,
    active: Active,
    history: Vec<Option<String>>,
}

fn opaque(q: &Request) -> bool {
    q.view == View::Evidence && q.evidence_mode != EvidenceMode::Browse
}
fn helper(v: View) -> bool {
    matches!(v, View::Assistant | View::Check)
}
fn import(v: View) -> bool {
    matches!(
        v,
        View::Compare | View::Doctor | View::Package | View::Behavior
    )
}

impl Desktop {
    fn has_queue(&self) -> bool {
        self.snapshot.as_ref().is_some_and(|s| {
            matches!(s.report, ResultReport::Current { .. }) && s.overview.locations > 0
        })
    }
    pub(super) fn browse_sensitive(&self, q: &Request) -> bool {
        helper(q.view) || (import(q.view) && q.version.is_none())
    }
    pub(super) fn change_tab(&mut self, view: View) {
        self.activate_view(view, true);
    }
    fn activate_view(&mut self, view: View, reload: bool) {
        self.cancel();
        self.browse.focus_query = false;
        self.error = None;
        let mut next = Request::open(self.request.root.clone());
        next.revision.clone_from(&self.request.revision);
        next.view = view;
        if view == View::Evidence {
            next.evidence_mode = EvidenceMode::Browse;
        }
        let mut leaving = std::mem::replace(&mut self.request, next);
        if helper(leaving.view) || import(leaving.view) {
            // Restore the editable form only. Never run a checker or open private files on tab activation.
            leaving.input.clear();
            leaving.offset = 0;
            leaving.version = None;
            leaving.baseline_revision = None;
            leaving.cursor = None;
            leaving.check_guard = None;
        }
        self.browse.tabs.push(Tab {
            request: leaving,
            draft: std::mem::take(&mut self.draft),
            options: std::mem::take(&mut self.options),
            active: std::mem::take(&mut self.browse.active),
            history: std::mem::take(&mut self.history),
        });
        if let Some(s) = &mut self.snapshot {
            s.page = Default::default();
        }
        if let Some(i) = self
            .browse
            .tabs
            .iter()
            .position(|tab| tab.request.view == view)
        {
            let tab = self.browse.tabs.swap_remove(i);
            self.request = tab.request;
            self.draft = tab.draft;
            self.options = tab.options;
            self.browse.active = tab.active;
            self.history = tab.history;
            self.browse.active.restore = true;
        } else {
            self.browse.active.mode = self.request.evidence_mode;
            if view == View::Check {
                if let Some(path) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.suggested_exe.as_ref())
                {
                    self.draft = path.display().to_string();
                }
            }
        }
        let observations = self.snapshot.as_ref().is_some_and(|s| s.observations);
        let load = match view {
            View::Overview | View::Jobs => true,
            View::Investigate => self.has_queue(),
            View::Search => self.request.contains || !self.request.input.is_empty(),
            View::Evidence => observations,
            _ => false,
        };
        if load && reload {
            self.fetch();
        }
    }
    pub(super) fn commit_browse(&mut self, q: &Request) {
        let old = &self.request;
        let active = &mut self.browse.active;
        if opaque(q) && old.view == View::Evidence && old.evidence_mode == EvidenceMode::Browse {
            active.directory = Some((old.clone(), active.selected));
        }
        if opaque(q)
            && opaque(old)
            && old.input == q.input
            && old.evidence_mode == q.evidence_mode
            && q.limit == old.limit
        {
            if q.offset > old.offset {
                self.history.push(old.cursor.clone());
            } else if q.offset < old.offset {
                self.history.truncate(q.offset / q.limit);
            }
        } else {
            self.history.clear();
        }
        if q.view == View::Investigate && !q.input.is_empty() && old.input.is_empty() {
            self.investigation.selected = active.selected;
        }
        if old.limit != q.limit {
            active.selected = (old.offset + active.selected)
                .saturating_sub(q.offset)
                .min(q.limit - 1);
        } else if !active.restore {
            active.selected = 0;
        }
        active.restore = false;
        active.reveal = true;
        active.page = (q.offset / q.limit + 1).to_string();
        if q.view == View::Investigate {
            if q.input.is_empty() {
                if !old.input.is_empty() {
                    active.selected = self.investigation.selected;
                    self.draft.clear();
                }
                self.investigation.resume = q.offset / q.limit + 1;
                self.investigation.page = self.investigation.resume.to_string();
            } else if old.input.is_empty() {
                self.investigation.resume = old.offset / old.limit + 1;
            }
        }
        if q.view == View::Evidence && q.evidence_mode == EvidenceMode::Browse {
            if let Some((directory, index)) = active.directory.take() {
                if directory.offset == q.offset
                    && directory.input == q.input
                    && directory.filter == q.filter
                {
                    active.selected = index;
                }
            }
        }
        self.browse.attempt = None;
    }
    fn read_page(&mut self, q: Request) {
        self.queue(Work::Read(Box::new(q)));
    }
    fn fresh(&self) -> Request {
        let mut q = self.request.clone();
        q.cursor = None;
        q.offset = 0;
        q.version = None;
        q.baseline_revision = None;
        q
    }
    pub(super) fn show_evidence(&mut self, key: String, mode: EvidenceMode) {
        let source = self.request.view;
        if source != View::Evidence {
            self.change_tab_for_evidence(source);
        } else if self.request.evidence_mode == EvidenceMode::Browse {
            self.browse.active.directory =
                Some((self.request.clone(), self.browse.active.selected));
        }
        self.draft = key;
        self.browse.active.mode = mode;
        self.submit_query();
    }
    fn change_tab_for_evidence(&mut self, source: View) {
        self.browse.origin = Some(source);
        self.activate_view(View::Evidence, false);
        self.browse.active.restore = false;
        if self.request.evidence_mode == EvidenceMode::Browse {
            self.browse.active.directory =
                Some((self.request.clone(), self.browse.active.selected));
        }
    }

    pub(super) fn browse_project(&mut self, ui: &mut Ui) {
        let view = self.request.view;
        if !self.query_controls(ui) {
            return;
        }
        if self.pending && self.reading_page {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(
                    ui,
                    if self.browse.attempt.as_ref().is_some_and(|q| {
                        q.view == View::Investigate && q.input.is_empty() && q.custom_queue()
                    }) {
                        "Reading the full activity queue… Press Esc to cancel."
                    } else {
                        "Reading the requested page…"
                    },
                );
            });
        }
        if let Some(e) = &self.error {
            ui.colored_label(WARNING, e);
            if !import(view) {
                if let Some(q) = self.browse.attempt.as_ref() {
                    if ui.button("Retry request").clicked() {
                        self.read_page((**q).clone());
                        return;
                    }
                }
            }
        }
        if view == View::Investigate
            && !self.request.input.is_empty()
            && self
                .snapshot
                .as_ref()
                .is_some_and(|s| !s.page.grid.is_empty())
        {
            self.location_detail(ui);
            return;
        }
        let Some(s) = self.snapshot.as_ref() else {
            return;
        };
        let page = &s.page;
        let empty = page.grid.is_empty() && page.rows.is_empty();
        let ok = page.evidence_status == Some(sledgehammer_discover::evidence::Status::Ok);
        let has_outcome = page.summary.iter().any(|(label, _)| label == "Outcome");
        let headline =
            if ok && view == View::Evidence && self.request.evidence_mode == EvidenceMode::Function
            {
                let input = self.request.input.trim();
                let location = detail::location(input, &s.build).unwrap_or(input);
                let noun = if page.total == 1 { "fact" } else { "facts" };
                format!(
                    "{} {noun} for {}",
                    project::count(page.total),
                    data::clipped(location)
                )
            } else {
                page.headline.clone()
            };
        let redundant_count = matches!(
            view,
            View::Overview | View::Jobs | View::Investigate | View::Search | View::Evidence
        ) && !opaque(&self.request)
            && page.total > data::LIMIT
            && page
                .headline
                .split_whitespace()
                .next()
                .is_some_and(|v| v.parse::<usize>().is_ok());
        if !headline.is_empty() && !(has_outcome && ok) && !redundant_count {
            ui.add(egui::Label::new(RichText::new(headline).size(16.).strong()).wrap());
        }
        if !page.summary.is_empty() {
            ui.push_id(
                (
                    &self.request.root,
                    &self.request.input,
                    self.request.evidence_mode as u8,
                    self.request.offset,
                ),
                |ui| detail::summary(ui, &page.summary, &s.build, page.outcome.as_deref()),
            );
        }
        if empty && !self.pending && self.error.is_none() {
            let message = match view {
                View::Search if self.request.input.is_empty() && !self.request.contains => {
                    if self.browse.active.contains {
                        "Enter part of a name or browse the full name index."
                    } else {
                        "Enter an exact name or choose Contains to search for part of one."
                    }
                }
                View::Search if self.request.input.is_empty() => {
                    concat!(
                        "This revision contains no indexed names. ",
                        "Use recording activity to investigate locations instead."
                    )
                }
                View::Search => {
                    "No matching names. Try a shorter fragment in Contains."
                }
                View::Evidence if opaque(&self.request) => {
                    "No facts were found for this lookup. Browse keys to check the available observations."
                }
                View::Evidence => {
                    "No matching keys. Clear the filter to browse all imported observations."
                }
                View::Investigate if self.request.custom_queue() && self.request.input.is_empty() => {
                    "No locations match this filter. Reset the queue to see all activity."
                }
                View::Investigate => {
                    "No activity here. Import recordings in Project setup or try another location."
                }
                View::Jobs => {
                    "No saved jobs match this filter."
                }
                View::Overview => {
                    "No sources match this filter."
                }
                _ => {
                    "No rows to display."
                }
            };
            muted(ui, message);
            if view == View::Search
                && self.request.input.is_empty()
                && self.request.contains
                && self.has_queue()
                && ui.button("Browse investigations").clicked()
            {
                self.switch(View::Investigate);
                return;
            }
        }
        if self.snapshot.as_ref().is_some_and(|s| {
            !s.page.grid.is_empty() || !s.page.rows.is_empty() || view == View::Investigate
        }) {
            ui.add_enabled_ui(!self.pending, |ui| self.pager(ui));
        }
        if !empty || view == View::Investigate {
            ui.add_enabled_ui(!self.pending, |ui| {
                self.table(ui);
            });
        }
        if let Some(page) = self.snapshot.as_ref().map(|s| &s.page) {
            let explained = view == View::Investigate
                && page
                    .grid
                    .get(self.browse.active.selected)
                    .is_some_and(|row| row.facts.iter().any(|(label, _)| label == "Limitations"));
            if !explained
                && !page.note.is_empty()
                && !page.summary.iter().any(|(_, v)| v == &page.note)
            {
                muted(ui, &page.note);
            }
        }
        if let Some(ResultReport::Current {
            comparison,
            offline_run,
            ..
        }) = self.snapshot.as_ref().map(|s| &s.report)
        {
            let extra = match view {
                View::Investigate => comparison.as_ref().map(|x| ("Held-out comparison", x)),
                View::Jobs => offline_run
                    .as_ref()
                    .map(|x| ("Saved stages and input digests", x)),
                _ => None,
            };
            if let Some((label, value)) = extra {
                ui.collapsing(label, |ui| {
                    ui.monospace(value);
                });
            }
        }
    }
}
