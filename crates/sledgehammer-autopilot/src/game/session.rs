use super::*;
use sledgehammer_discover::goals_ops::{validate_focus_question, GoalWorkspace};

/// Why no goal can be focused in a program that is packed or encrypted.
const CODE_CLOSED: &str = "The program's code is packed or encrypted on disk, so no goal can be \
     focused in it. The project was written. Work from data files, saves and what the game shows.";

impl ReadyGame {
    /// Digest of the executable and bounded companion selection.
    #[must_use]
    pub fn installation_digest(&self) -> &str {
        self.set.digest()
    }

    /// Companion findings from the checked first pass.
    #[must_use]
    pub const fn modules(&self) -> &modules::ModuleReport {
        &self.report
    }

    /// Validate the current offline installation, project and run.
    /// # Errors
    /// Returns a redacted error when the session must be reopened.
    pub fn check_current(&self) -> Result<(), String> {
        self.validate().map_err(|_| STALE_SESSION.into())
    }

    fn validate(&self) -> Result<(), String> {
        let m = &self.mission;
        let game = &m.game;
        let root = m.install_root();
        let relative = game.exe.strip_prefix(&root).map_err(|_| "exe")?;
        let build = &self.recon.exe_sha256;
        if self.recon.refuses_all().is_some()
            || build_digest(&root, relative)? != *build
            || !self.set.is_current()
            || folder_project(
                &root,
                &game.exe,
                self.installation_digest(),
                game.project.parent().ok_or("project")?,
            )? != game.project
            || offline(&root, &game.exe, &game.project)? != *m
            || existing(m)?.as_ref() != Some(&self.run_dir)
            || self.run_dir.read_state()?.status != RunStatus::Finished
            || recon::read_recon(&self.run_dir.recon_path())?.exe_sha256 != *build
        {
            return Err("session".into());
        }
        let project = Project::open(&game.project)?;
        let cat = load_from_project(&game.project)?.ok_or("goals")?;
        if project.main_sha256 != *build
            || project.revision != self.revision
            || cat.build != *build
            || cat.project_revision.as_ref() != Some(&self.revision)
        {
            return Err("project".into());
        }
        Ok(())
    }

    pub(crate) fn require_active(&self) -> Result<(), String> {
        match halted(&self.run_dir) {
            Ok(None) => Ok(()),
            _ => Err("Offline work halted.".into()),
        }
    }

    /// Refresh the private inventory from current evidence.
    /// # Errors
    /// Refuses stale or halted sessions.
    pub fn inventory(&self) -> Result<capabilities::Inventory, String> {
        self.require_active()?;
        self.check_current()?;
        self.require_active()?;
        let snapshot = capabilities::refresh(self)?;
        self.require_active()?;
        Ok(snapshot)
    }

    /// Evaluate live-session eligibility independent of folder mode's `consent = "never"`.
    /// Still fails closed on anti-cheat, Store/GDK builds, online-only titles, `NEVER_LIVE`,
    /// and engine-pack hazards (including unlisted titles of a recognizing pack).
    #[must_use]
    pub fn live_handoff_verdict(&self) -> crate::fence::LiveVerdict {
        use crate::fence::{LaunchCondition, LiveRule, LiveVerdict};
        let refusals: Vec<_> = self
            .recon
            .live
            .refusals
            .iter()
            .filter(|r| r.rule != LiveRule::ConsentNever)
            .cloned()
            .collect();
        let mut conditions = self.recon.live.conditions.clone();
        if !conditions.contains(&LaunchCondition::AskOwnerFirst) {
            conditions.push(LaunchCondition::AskOwnerFirst);
        }
        LiveVerdict {
            allowed: refusals.is_empty(),
            refusals,
            conditions,
        }
    }

    /// Focus a redacted, offline workspace under the caller's writer lock.
    /// # Errors
    /// Refuses stale, protected, halted or mismatched sessions.
    pub fn focus(&self, workspace: &mut GoalWorkspace, question: &str) -> Result<Value, String> {
        self.focus_with_context(workspace, question, false)
    }

    /// Focus an offline workspace under the caller's writer lock.
    /// When `allow_local_context` is `false`, refuses an unredacted workspace.
    /// # Errors
    /// Refuses stale, protected, halted or mismatched sessions.
    pub fn focus_with_context(
        &self,
        workspace: &mut GoalWorkspace,
        question: &str,
        allow_local_context: bool,
    ) -> Result<Value, String> {
        validate_focus_question(question)?;
        self.require_active()?;
        self.check_current()?;
        if !self.recon.opaque_ranges.is_empty() || !self.recon.identify.code.readable_on_disk {
            return Err(CODE_CLOSED.into());
        }
        if (!allow_local_context && !workspace.redact())
            || workspace.project_dir() != self.mission.game.project
            || workspace.build() != self.recon.exe_sha256
            || workspace.revision() != self.revision
        {
            return Err("Focus unavailable for this workspace.".into());
        }
        self.require_active()?;
        let project = &self.mission.game.project;
        let fence = Fence::new(&self.mission, &self.recon, project);
        let mut value = workspace
            .focus_goal_guarded(question, |original, goal| {
                fence.check_goal(goal).map_err(|_| "Protected goal.")?;
                self.require_active()?;
                if original.get(&goal.id).is_none() {
                    self.check_current()?;
                    if load_from_project(project)?.as_ref() != Some(original) {
                        return Err(STALE_SESSION.into());
                    }
                    self.require_active()?;
                }
                Ok(())
            })
            .map_err(|_| "Could not focus this goal.")?;
        self.modules().add_focus(&mut value);
        value["build"] = json!(self.recon.exe_sha256);
        value["installation_digest"] = json!(self.installation_digest());
        value["module_id"] = json!("main");
        self.require_active()?;
        Ok(value)
    }
}
