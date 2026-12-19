//! When the harness stops or pauses a run (design section 5.4). The model decides the
//! order of work, the experiments and when to go live; the harness decides only when
//! to stop:
//!
//! * the owner's `stop` flag;
//! * a hazard: recon found a pack that refuses all work on this title, or a hazard was
//!   recorded in the journal during the run;
//! * the game crashed [`MAX_CRASHES`] times;
//! * the owner's spending cap is reached (only when `model_usd` is above 0);
//! * [`MAX_MISSES`] steps in a row failed;
//! * and the `pause` flag pauses it.
//!
//! [`check`] returns the first that holds, in that order. The harness and the MCP
//! server both call it: the server refuses every tool call once it holds and tells the
//! model to end its session.

use serde::Serialize;

use crate::journal::Summary;
use crate::rundir::Flags;

/// Game crashes that stop a run.
pub const MAX_CRASHES: u32 = 2;
/// Failed steps in a row that stop a run (as a directed session stops after five
/// actions in a row that miss).
pub const MAX_MISSES: u32 = 5;

/// Why a run must stop or pause.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum Halt {
    /// The owner set the `stop` flag.
    StopFlag,
    /// A hazard was flagged.
    Hazard {
        /// What the hazard is.
        reason: String,
    },
    /// The game crashed too often.
    Crashes {
        /// Crashes so far.
        count: u32,
    },
    /// The owner's spending cap is reached.
    CapReached {
        /// Spend so far, US dollars.
        spent_usd: f64,
        /// The cap, US dollars.
        cap_usd: f64,
    },
    /// Too many steps in a row failed.
    Misses {
        /// Failed steps in a row.
        count: u32,
    },
    /// The owner set the `pause` flag.
    Pause,
    /// `state.json` says the run is over (`stopped` or `finished`). [`check`] never returns
    /// this; the MCP server checks it before each call, so a session that outlived its run
    /// changes nothing.
    RunOver {
        /// The run's status.
        status: String,
    },
}

impl Halt {
    /// Whether the run pauses (and `run` may resume it) rather than stops.
    #[must_use]
    pub const fn is_pause(&self) -> bool {
        matches!(self, Self::Pause)
    }

    /// The rule and its fields, plus `reason` in words: `{"rule": "pause", "reason": ...}`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        v["reason"] = serde_json::Value::String(self.reason());
        v
    }

    /// The reason in words.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::StopFlag => "the owner stopped the run".into(),
            Self::Hazard { reason } => format!("a hazard was flagged: {reason}"),
            Self::Crashes { count } => format!("the game crashed {count} times"),
            Self::CapReached { spent_usd, cap_usd } => {
                format!("the spending cap is reached (${spent_usd:.2} of ${cap_usd:.2})")
            }
            Self::Misses { count } => format!("{count} steps in a row failed"),
            Self::Pause => "the owner paused the run".into(),
            Self::RunOver { status } => format!("the run is over ({status})"),
        }
    }
}

/// What the stop rules look at.
#[derive(Debug, Clone, Copy)]
pub struct StopInputs<'a> {
    /// The owner's cap in US dollars; 0 means no cap.
    pub cap_usd: f64,
    /// The journal so far.
    pub summary: &'a Summary,
    /// The owner's flags.
    pub flags: Flags,
    /// A hazard recon found that refuses all work on this title.
    pub recon_hazard: Option<&'a str>,
}

/// The first reason to stop or pause, if any.
#[must_use]
pub fn check(inputs: &StopInputs<'_>) -> Option<Halt> {
    if inputs.flags.stop {
        return Some(Halt::StopFlag);
    }
    if let Some(reason) = inputs.recon_hazard {
        return Some(Halt::Hazard {
            reason: reason.to_owned(),
        });
    }
    if let Some(reason) = inputs.summary.hazards.first() {
        return Some(Halt::Hazard {
            reason: reason.clone(),
        });
    }
    if inputs.summary.crashes >= MAX_CRASHES {
        return Some(Halt::Crashes {
            count: inputs.summary.crashes,
        });
    }
    if inputs.cap_usd > 0.0 && inputs.summary.cost_usd() >= inputs.cap_usd {
        return Some(Halt::CapReached {
            spent_usd: inputs.summary.cost_usd(),
            cap_usd: inputs.cap_usd,
        });
    }
    if inputs.summary.consecutive_misses >= MAX_MISSES {
        return Some(Halt::Misses {
            count: inputs.summary.consecutive_misses,
        });
    }
    if inputs.flags.pause {
        return Some(Halt::Pause);
    }
    None
}
