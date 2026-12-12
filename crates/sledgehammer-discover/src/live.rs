//! Harvesting an image as it runs.
//!
//! Some games ship an EXE whose code is encrypted or scrambled on disk and restored only
//! once the game runs (anti-tamper protection). A harvest of the file then finds almost
//! nothing. [`harvest_image`] runs the same [`catalog::harvest`] and
//! [`CallGraph::build`] over an image as mapped in memory, and a [`Harvest`] keeps only
//! what they derive: strings, class names, registries and call edges. No code bytes are
//! kept, so the file holds the game's names and strings and stays on the developer's PC,
//! like a catalog.
//!
//! The in-process side lives in `sledgehammer-recorder` (it copies the running module
//! into memory and calls [`harvest_image`]); `sledgehammer-mcp --harvest` loads the file
//! in place of a harvest of the EXE on disk.
//!
//! [`catalog::harvest`]: crate::catalog::harvest

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use crate::callgraph::{CallGraph, GraphEdges};
use crate::catalog::{harvest, Catalog};

/// [`Harvest::format`] of this version.
pub const HARVEST_FORMAT: u32 = 1;

/// What a harvest of a running image found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Harvest {
    /// [`HARVEST_FORMAT`].
    pub format: u32,
    /// Lowercase hex SHA-256 of the EXE file the image was loaded from.
    pub exe_sha256: String,
    /// When and how it was taken, in words (for example "in-process, 120 s after the
    /// first frame").
    pub taken: String,
    /// Classes, code-referenced strings and registries.
    pub catalog: Catalog,
    /// Calls and global references.
    pub graph: GraphEdges,
}

impl Harvest {
    /// The call graph.
    #[must_use]
    pub fn call_graph(&self) -> CallGraph {
        CallGraph::from_edges(&self.graph)
    }

    /// Checks the format and that it belongs to the EXE with `exe_sha256`.
    ///
    /// # Errors
    ///
    /// Says what does not match.
    pub fn check(&self, exe_sha256: &str) -> Result<(), String> {
        if self.format != HARVEST_FORMAT {
            return Err(format!(
                "harvest format {} (this build reads {HARVEST_FORMAT})",
                self.format
            ));
        }
        if !self.exe_sha256.eq_ignore_ascii_case(exe_sha256) {
            return Err(format!(
                "harvested from EXE {} but this is {exe_sha256}",
                self.exe_sha256
            ));
        }
        Ok(())
    }
}

/// Harvests `image` (normally a copy of a running module, see
/// [`PeImage::from_mapped`]).
#[must_use]
pub fn harvest_image(image: &PeImage<'_>, exe_sha256: &str, taken: &str) -> Harvest {
    Harvest {
        format: HARVEST_FORMAT,
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        taken: taken.to_owned(),
        catalog: harvest(image),
        graph: CallGraph::build(image).to_edges(),
    }
}
