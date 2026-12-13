//! Persistent job states for one project, kept beside the module objects.
//!
//! A job is identified by its kind and input digest. Its version and upstream
//! job IDs say what it was computed from. A changed version or upstream list
//! resets the job to pending and resets every job that depends on it, while
//! unrelated jobs keep their state. A job still marked running when a writer
//! starts was interrupted and goes back to pending. The ledger records
//! progress only: module objects and manifests remain the source of truth.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{atomic, io_error, read_private};

const FILE: &str = "ledger.json";
const SCHEMA: u32 = 1;
const LIMIT: u64 = 64 * 1024 * 1024;

/// Where a job stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Not started, or reset by an upstream change.
    Pending,
    /// Started by a writer that has not finished it.
    Running,
    /// Finished successfully.
    Done,
    /// Deliberately not attempted.
    Skipped,
    /// Attempted and failed.
    Failed,
    /// Requested but unavailable in this build.
    Deferred,
}

/// One unit of work and the inputs it depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Rules version used to compute the job.
    pub version: String,
    /// IDs of the jobs this one was computed from.
    pub upstream: BTreeSet<String>,
    /// Current state.
    pub state: State,
}

/// All jobs of a project, by `kind:input` ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    schema: u32,
    /// Jobs in ID order.
    pub jobs: BTreeMap<String, Job>,
}

/// The ID of a job: its kind and its input digest or name.
#[must_use]
pub fn id(kind: &str, input: &str) -> String {
    format!("{kind}:{input}")
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            jobs: BTreeMap::new(),
        }
    }
}

impl Ledger {
    /// Read the project's ledger. A project without one starts empty.
    ///
    /// # Errors
    /// A damaged, oversized or unsupported ledger.
    pub fn load(out: &Path) -> Result<Self, String> {
        match read_private(out, Path::new(FILE), LIMIT) {
            Ok(bytes) => {
                let ledger: Self = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("damaged project ledger: {e}"))?;
                if ledger.schema != SCHEMA || bytes.len() as u64 > LIMIT {
                    return Err("unsupported or oversized project ledger".into());
                }
                Ok(ledger)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(io_error(e)),
        }
    }

    /// Replace the ledger atomically.
    ///
    /// # Errors
    /// Storage failure.
    pub fn save(&self, out: &Path) -> Result<(), String> {
        atomic(
            &out.join(FILE),
            &serde_json::to_vec(self).map_err(io_error)?,
        )
    }

    /// Return interrupted jobs to pending and count them.
    pub fn requeue(&mut self) -> usize {
        let mut count = 0;
        for job in self.jobs.values_mut() {
            if job.state == State::Running {
                job.state = State::Pending;
                count += 1;
            }
        }
        count
    }

    /// Declare a job. A new job, or one whose version or upstream changed,
    /// becomes pending and resets its descendants. Otherwise its state stays.
    pub fn declare(&mut self, id: &str, version: &str, upstream: BTreeSet<String>) {
        let changed = self
            .jobs
            .get(id)
            .is_none_or(|j| j.version != version || j.upstream != upstream);
        if changed {
            self.jobs.insert(
                id.to_owned(),
                Job {
                    version: version.to_owned(),
                    upstream,
                    state: State::Pending,
                },
            );
            self.invalidate(id);
        }
    }

    /// Set a declared job's state. Leaving done resets its descendants.
    pub fn set(&mut self, id: &str, state: State) {
        if let Some(job) = self.jobs.get_mut(id) {
            let was = std::mem::replace(&mut job.state, state);
            if was == State::Done && state != State::Done {
                self.invalidate(id);
            }
        }
    }

    /// State of a job, if declared.
    #[must_use]
    pub fn state(&self, id: &str) -> Option<State> {
        self.jobs.get(id).map(|j| j.state)
    }

    /// Reset every transitive descendant of `id` to pending.
    fn invalidate(&mut self, id: &str) {
        let mut queue = vec![id.to_owned()];
        let mut seen = BTreeSet::new();
        while let Some(parent) = queue.pop() {
            for (child, job) in &mut self.jobs {
                if job.upstream.contains(&parent) && seen.insert(child.clone()) {
                    job.state = State::Pending;
                    queue.push(child.clone());
                }
            }
        }
    }
}
