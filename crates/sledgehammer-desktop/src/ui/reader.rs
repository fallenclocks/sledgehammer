//! One reader owns disk access and the comparison cache. A route is committed
//! only after its first page has loaded, so a failed open is non-destructive.
use super::*;
use crate::runner::setup::{self, Route};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
pub(super) type Generation = Arc<AtomicU64>;

pub(super) enum Work {
    Read(Box<Request>),
    RefreshOverview(PathBuf),
    Revalidate(PathBuf, Box<Snapshot>),
    Open(PathBuf),
    SelectExecutable(PathBuf, PathBuf, bool),
    DropIntoSetup(PathBuf, Option<Box<crate::profiles::Profile>>),
    Preset(String),
    Cards,
}
pub(super) enum Loaded {
    Page(Box<Request>, Box<Snapshot>),
    Overview(Box<Snapshot>),
    Unchanged(Box<Snapshot>),
    Updated(Box<Snapshot>),
    Project(PathBuf, Box<Snapshot>),
    Setup(Box<setup::Setup>),
    DropIntoSetup(Box<setup::Setup>),
    Cards(Vec<Result<serde_json::Value, String>>),
    Choices(Vec<setup::Setup>, bool),
}
pub(super) type Reply = (u64, Result<Loaded, String>);
pub(super) type Queue = Sender<(u64, Work)>;

fn resolve(
    work: Work,
    cache: &mut Option<data::Comparison>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Loaded, String> {
    let into_setup = matches!(
        work,
        Work::DropIntoSetup(..) | Work::SelectExecutable(_, _, true)
    );
    let route = match work {
        Work::Read(q) => {
            return data::load_cancellable(&q, cache, cancelled)
                .map(|s| Loaded::Page(q, Box::new(s)))
        }
        Work::RefreshOverview(root) => {
            // Never retry the original request: it could invoke a helper or read an import.
            return data::load_cancellable(&Request::open(root), cache, cancelled)
                .map(|s| Loaded::Overview(Box::new(s)))
                .map_err(|e| {
                    format!("Project changed. Overview is unavailable. Use Reload to retry. {e}")
                });
        }
        Work::Revalidate(root, previous) => {
            // A failed run may have written checkpoints. Only reload Overview here:
            // the previous view could run an external helper or open another input.
            let current =
                data::load_cancellable(&Request::open(root), cache, cancelled).map_err(|e| {
                    format!("Could not refresh the open project. Use Reload to retry. {e}")
                })?;
            return Ok(
                if current.revision == previous.revision
                    && current.build == previous.build
                    && current.report == previous.report
                    && current.activity == previous.activity
                    && current.profile == previous.profile
                    && current.suggested_exe == previous.suggested_exe
                {
                    Loaded::Unchanged(previous)
                } else {
                    Loaded::Updated(Box::new(current))
                },
            );
        }
        Work::Cards => return Ok(Loaded::Cards(setup::cards())),
        Work::SelectExecutable(root, relative, _) => setup::selected_executable(&root, &relative)?,
        Work::Open(path) => setup::classify(&path)?,
        Work::DropIntoSetup(path, profile) => setup::classify_drop(&path, profile.map(|p| *p))?,
        Work::Preset(slug) => setup::preset(&slug)?,
    };
    match route {
        Route::Choices(forms) => Ok(Loaded::Choices(forms, into_setup)),
        Route::Setup(form) if into_setup => Ok(Loaded::DropIntoSetup(form)),
        Route::Setup(form) => Ok(Loaded::Setup(form)),
        Route::Project(root) => {
            let snapshot = data::load_cancellable(&Request::open(root.clone()), cache, cancelled)?;
            Ok(Loaded::Project(root, Box::new(snapshot)))
        }
    }
}

fn dispatch(
    id: u64,
    generation: &Generation,
    run: impl FnOnce(&dyn Fn() -> bool) -> Result<Loaded, String>,
) -> Option<Reply> {
    let cancelled = || generation.load(Ordering::Acquire) != id;
    if cancelled() {
        return None;
    }
    let result = run(&cancelled);
    (!cancelled()).then_some((id, result))
}
pub(super) fn start(ctx: &Context, generation: Generation) -> (Queue, Receiver<Reply>) {
    let (send, requests) = mpsc::channel::<(u64, Work)>();
    let (reply, receive) = mpsc::channel();
    let repaint = ctx.clone();
    std::thread::spawn(move || {
        let mut cache = None;
        while let Ok(mut job) = requests.recv() {
            for newer in requests.try_iter() {
                job = newer;
            }
            // A panic in a reader must answer the request, or the spinner never ends.
            let Some(answer) = dispatch(job.0, &generation, |cancelled| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    resolve(job.1, &mut cache, cancelled)
                }))
                .unwrap_or_else(|_| {
                    cache = None;
                    Err("Internal error while reading local files. Try again.".into())
                })
            }) else {
                continue;
            };
            if reply.send(answer).is_err() {
                break;
            }
            repaint.request_repaint();
        }
    });
    (send, receive)
}

impl Desktop {
    pub(super) fn cancel(&mut self) {
        if self.pending && self.reading_page {
            self.error = Some("Request cancelled. Submit again to read the latest results.".into());
        }
        self.browse.attempt = None;
        self.serial += 1;
        self.generation.store(self.serial, Ordering::Release);
        self.pending = false;
        self.open_error = None;
    }
    pub(super) fn queue(&mut self, work: Work) {
        if self.runner.busy() || self.synthetic {
            return;
        }
        self.cancel();
        self.reading_page = matches!(work, Work::Read(_));
        if self.reading_page {
            if let Work::Read(q) = &work {
                self.browse.attempt = Some(q.clone());
                // A fresh helper/import submission must not leave an old response visible.
                if self.browse_sensitive(q) {
                    if let Some(s) = &mut self.snapshot {
                        s.page = Default::default();
                    }
                    self.browse.active.selected = 0;
                }
            }
            self.error = None;
        }
        self.pending = self.send.send((self.serial, work)).is_ok();
        if !self.pending {
            self.open_error = Some("Reader stopped. Restart Desktop to continue.".into());
        }
    }
    pub(super) fn open(&mut self, path: PathBuf) {
        self.open_dialog = false;
        self.queue(Work::Open(path));
    }
    pub(super) fn fetch(&mut self) {
        self.error = None;
        let mut request = self.request.clone();
        if request.view == View::Check {
            request.check_guard = self.snapshot.as_ref().and_then(data::CheckGuard::capture);
            if request.check_guard.is_none() {
                self.error = Some("Reload the project to verify its profile and report.".into());
                return;
            }
        }
        self.queue(Work::Read(Box::new(request)));
    }
    fn loaded(&mut self, s: Snapshot) {
        self.request.revision = Some(s.revision.clone());
        self.request.version.clone_from(&s.page.version);
        self.request
            .baseline_revision
            .clone_from(&s.page.baseline_revision);
        self.snapshot = Some(s);
    }
    pub(super) fn revalidate(&mut self) {
        self.cancel();
        if let Some(previous) = self.snapshot.take() {
            self.queue(Work::Revalidate(
                self.request.root.clone(),
                Box::new(previous),
            ));
        }
    }
    fn clear_project(&mut self, root: PathBuf) {
        self.snapshot = None;
        self.monitor.reset();
        self.browse = Default::default();
        self.history.clear();
        self.investigation = Default::default();
        self.draft.clear();
        self.options = Default::default();
        self.error = None;
        self.path = root.display().to_string();
        self.request = Request::open(root);
    }
    fn reset_project(&mut self, root: PathBuf, s: Snapshot) {
        let same_root = !root.as_os_str().is_empty() && self.request.root == root;
        self.clear_project(root);
        self.guided.reset_for_project(same_root, &s);
        self.loaded(s);
    }
    pub(super) fn collect(&mut self) {
        while let Ok((id, result)) = self.receive.try_recv() {
            if id != self.serial || self.runner.busy() {
                continue;
            }
            self.pending = false;
            match result {
                Ok(Loaded::Unchanged(previous)) => self.snapshot = Some(*previous),
                Ok(Loaded::Updated(current)) => {
                    self.reset_project(self.request.root.clone(), *current)
                }
                Ok(Loaded::Choices(forms, drop)) => {
                    self.open_dialog = false;
                    self.monitor.preview = false;
                    if forms.is_empty() {
                        self.open_error = Some("No matching profiles found.".into());
                    } else {
                        self.choices = Some((forms, drop));
                    }
                }
                Ok(Loaded::Cards(cards)) => self.cards = Some(cards),
                Ok(Loaded::Overview(s)) => {
                    self.loaded(*s);
                    self.open_error =
                        Some("Project changed. Overview now shows the updated index.".into());
                }
                Ok(Loaded::Page(q, s)) => {
                    if self.snapshot.as_ref().is_some_and(|old| {
                        old.revision != s.revision
                            || old.build != s.build
                            || old.report != s.report
                            || old.profile != s.profile
                            || old.activity != s.activity
                    }) {
                        self.clear_project(q.root.clone());
                        self.queue(Work::RefreshOverview(q.root));
                        continue;
                    }
                    self.commit_browse(&q);
                    self.request = *q;
                    self.error = None;
                    self.loaded(*s);
                }
                Ok(Loaded::DropIntoSetup(form)) => {
                    if let Err(reason) = self.runner.configure_drop(form) {
                        self.open_error = Some(reason);
                    }
                }
                Ok(Loaded::Setup(form)) => {
                    self.hide_patch();
                    self.runner.configure(form);
                }
                Ok(Loaded::Project(root, s)) => {
                    self.hide_patch();
                    self.runner.visible = false;
                    self.home = false;
                    self.local = true;
                    self.reset_project(root, *s);
                }
                Err(e) if self.reading_page => self.error = Some(e),
                Err(e) => self.open_error = Some(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changed_page_refreshes_only_overview() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let mut app = Desktop::new(
            &Context::default(),
            Launch::Example(false),
            false,
            None,
            false,
        );
        app.synthetic = false;
        app.local = true;
        let (send, jobs) = mpsc::channel();
        let (reply, receive) = mpsc::channel();
        app.send = send;
        app.receive = receive;
        let mut q = Request::open(root.clone());
        let mut updated = data::load(&q).unwrap();
        let expected = updated.page.rows.clone();
        assert!(!expected.is_empty());
        app.reset_project(root.clone(), data::load(&q).unwrap());
        app.snapshot.as_mut().unwrap().report = data::ResultReport::Missing;
        updated.page = Default::default();
        q.view = View::Assistant;
        q.input = "local-check".into();
        reply
            .send((app.serial, Ok(Loaded::Page(Box::new(q), Box::new(updated)))))
            .unwrap();
        app.collect();
        assert!(app.snapshot.is_none() && app.pending);
        assert_eq!(app.request.view, View::Overview);
        assert!(app.request.input.is_empty());
        let (id, work) = jobs.try_recv().unwrap();
        assert!(matches!(&work, Work::RefreshOverview(path) if path == &root));
        reply
            .send((id, resolve(work, &mut None, &|| false)))
            .unwrap();
        app.collect();
        assert_eq!(app.snapshot.unwrap().page.rows, expected);
        assert!(app.open_error.unwrap().contains("Project changed"));
        assert!(jobs.try_recv().is_err());
    }

    #[test]
    fn unavailable_overview_explains_how_to_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let failure = resolve(
            Work::RefreshOverview(tmp.path().to_owned()),
            &mut None,
            &|| false,
        )
        .err()
        .unwrap();
        assert!(failure.contains("Overview is unavailable") && failure.contains("Reload"));
    }

    #[test]
    fn cancelled_generation_skips_dispatch_and_drops_interrupted_replies() {
        let current = Generation::default();
        current.store(2, Ordering::Release);
        assert!(dispatch(1, &current, |_| panic!("cancelled job must not run")).is_none());
        assert!(dispatch(2, &current, |cancelled| {
            assert!(!cancelled());
            current.store(3, Ordering::Release);
            assert!(cancelled());
            Err("cancelled".into())
        })
        .is_none());
    }
}
