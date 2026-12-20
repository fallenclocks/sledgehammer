//! The `harvest` step: one live harvest through the `harvest_registries` tool.
//!
//! A recipe of harvest steps alone (the format keeps them apart from every other step)
//! needs no live session up and reads no screen: the tool starts its own session, with the
//! owner's consent as the mission asks, and the harvest sends no input. The call goes
//! through the same path as the model's own, so the fence refuses it for a build with any
//! opaque code section, and the step fails as refused.

use serde_json::{json, Value};
use sledgehammer_autopilot::harvest::HARVEST_TOOL;
use sledgehammer_autopilot::recipe::Step;

use super::{Runner, Stop};

/// The reason the step gives the owner in the consent request.
const REASON: &str = "a live harvest of this build's registries, from the recipe's harvest step: the catalog read from the file is thin";

impl Runner<'_> {
    /// One `harvest` step: the tool's counts go into the step log.
    pub(super) fn harvest_step(&mut self, path: &str, s: &Step) -> Result<(), Stop> {
        let mut found: Value = self.call(HARVEST_TOOL, &json!({ "reason": REASON }))?;
        if let Some(map) = found.as_object_mut() {
            map.remove("next");
        }
        self.note(path, s, found);
        Ok(())
    }
}
