//! The portable example cannot become the user's workspace or a writer destination.
use crate::data::{self, Request, Snapshot, View};
use eframe::egui::{Context, Ui};
use sledgehammer_discover::inventory;
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, Sender},
};

pub const RELEASES: [&str; 4] = ["A", "B", "C", "D"];

pub fn adjacent() -> Option<PathBuf> {
    let root = std::env::current_exe().ok()?.parent()?.join("example");
    inventory::open_file(&root, Path::new("requirements.json")).ok()?;
    Some(root)
}

fn paths(root: &Path, release: &str) -> Result<Request, String> {
    let (project, parent) = match release {
        "A" => ("A", None),
        "B" => ("B", Some("A")),
        "C" => ("C", Some("B")),
        "D" => ("C", Some("C")),
        _ => return Err("Expected release A, B, C or D".into()),
    };
    let mut q = Request::open(root.join(project).join("project"));
    let text = |p: PathBuf| {
        p.into_os_string()
            .into_string()
            .map_err(|_| "Invalid example path".to_string())
    };
    q.view = View::Package;
    q.options.example_release = Some(u32::from(release.as_bytes()[0] - b'A') + 1);
    q.input = text(root.join(release).join("package"))?;
    q.options.requirements = text(root.join("requirements.json"))?;
    if let Some(previous) = parent {
        q.options.parent = text(root.join(previous).join("package"))?;
    }
    Ok(q)
}

pub fn load(root: &Path, release: &str) -> Result<Snapshot, String> {
    let mut q = paths(root, release)?;
    // Validate every ancestor from the bundle root, including the release folder.
    let check = |file: &Path| -> Result<(), String> {
        let relative = file
            .strip_prefix(root)
            .map_err(|_| "Invalid example location")?;
        inventory::open_file(root, relative)
            .map_err(|e| format!("Cannot read {}. {e}", relative.display()))?;
        Ok(())
    };
    check(&q.root.join("project.json"))?;
    check(Path::new(&q.options.requirements))?;
    for dir in [&q.input, &q.options.parent]
        .into_iter()
        .filter(|d| !d.is_empty())
    {
        check(&Path::new(dir).join("manifest.json"))?;
        check(&Path::new(dir).join("table.shrt"))?;
    }
    let framework = root.join(release).join("framework.json");
    match std::fs::symlink_metadata(&framework) {
        Ok(_) => {
            check(&framework)?;
            q.options.framework = framework
                .into_os_string()
                .into_string()
                .map_err(|_| "Invalid example path")?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let snapshot = data::load(&q)?;
    if snapshot.page.next.is_some() {
        return Err("Unexpected example size".into());
    }
    Ok(snapshot)
}

type Reply = (u64, Result<Snapshot, String>);
pub struct Patch {
    pub visible: bool,
    selected: &'static str,
    serial: u64,
    requests: Sender<(u64, &'static str)>,
    replies: Receiver<Reply>,
    result: Option<Result<Snapshot, String>>,
}
impl Patch {
    pub fn new(ctx: &Context, root: PathBuf) -> Self {
        let (requests, rx) = mpsc::channel::<(u64, &'static str)>();
        let (tx, replies) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            while let Ok(mut request) = rx.recv() {
                for next in rx.try_iter() {
                    request = next;
                }
                if tx.send((request.0, load(&root, request.1))).is_err() {
                    break;
                }
                ctx.request_repaint();
            }
        });
        Self {
            visible: false,
            selected: "C",
            serial: 0,
            requests,
            replies,
            result: None,
        }
    }
    pub fn select(&mut self, release: &'static str) {
        self.selected = release;
        self.visible = true;
        self.serial += 1;
        self.result = None;
        if self.requests.send((self.serial, release)).is_err() {
            self.result = Some(Err("Example reader stopped".into()));
        }
    }
    #[cfg(test)]
    pub fn selection(&self) -> (&str, u64) {
        (self.selected, self.serial)
    }
    pub fn reload(&mut self) {
        self.select(self.selected);
    }
    pub fn ui(&mut self, ui: &mut Ui, maintainer: bool) {
        ui.horizontal_wrapped(|ui| {
            for release in RELEASES {
                if ui
                    .selectable_label(self.selected == release, format!("Release {release}"))
                    .clicked()
                {
                    self.select(release);
                }
            }
            if ui.button("Reload").clicked() {
                self.select(self.selected);
            }
        });
        crate::ui::muted(
            ui,
            if self.selected == "D" {
                "Synthetic   /   Unsigned   /   Library D uses game build C"
            } else {
                "Synthetic   /   Unsigned   /   Read-only package preview"
            },
        );
        while let Ok((id, result)) = self.replies.try_recv() {
            if id == self.serial {
                self.result = Some(result);
            }
        }
        match &self.result {
            None => {
                ui.spinner();
            }
            Some(Err(e)) => {
                ui.colored_label(
                    eframe::egui::Color32::from_rgb(148, 62, 12),
                    format!("Cannot load release {}. {e}", self.selected),
                );
            }
            Some(Ok(s)) => {
                ui.heading(&s.page.headline);
                if maintainer {
                    ui.monospace(&s.build);
                }
                for (i, (name, detail)) in s.page.rows.iter().enumerate() {
                    ui.separator();
                    ui.push_id((self.serial, i), |ui| {
                        ui.strong(name);
                        if maintainer || detail.contains("Restored after hold") {
                            ui.monospace(detail);
                        } else {
                            ui.collapsing("Show details", |ui| {
                                ui.monospace(detail);
                            });
                        }
                    });
                }
                crate::ui::muted(ui, &s.page.note);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_release_paths_and_invalid_example() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (release, project, parent) in [
            ("A", "A", ""),
            ("B", "B", "A"),
            ("C", "C", "B"),
            ("D", "C", "C"),
        ] {
            let q = paths(root, release).unwrap();
            assert_eq!(q.root, root.join(project).join("project"));
            assert_eq!(Path::new(&q.input), root.join(release).join("package"));
            if parent.is_empty() {
                assert!(q.options.parent.is_empty());
            } else {
                assert_eq!(
                    Path::new(&q.options.parent),
                    root.join(parent).join("package")
                );
            }
            assert!(load(root, release).is_err());
        }
        assert!(paths(root, "../C").is_err());
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 0);
    }
    #[test]
    fn switching_discards_previous_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut panel = Patch::new(&Context::default(), dir.path().into());
        assert!(!panel.visible);
        panel.select("C");
        panel.result = Some(Err("old".into()));
        panel.select("D");
        assert!(panel.result.is_none());
        panel.select("D");
        assert_eq!(panel.serial, 3);
    }
}
