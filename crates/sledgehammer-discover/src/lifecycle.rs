//! Free labels from the operating system: pick the game function that stands for an
//! event from call paths captured at moments Windows can see.
//!
//! A developer build taps the framework's file hooks. A file written under the game's
//! save folder is a `save`, a file read there is a `load`, and every other open is a
//! control (`other`). At each one it captures the call path of the thread that made
//! the call and keeps only the game module's functions, innermost first. The trigger
//! needs no knowledge of the game. Those paths are a `sledgehammer.os-events/1`
//! document ([`OsEvents`]).
//!
//! [`candidates`] then asks which function is on almost every event path and on almost
//! no other path, nearest the trigger first. The first is the candidate and the second
//! is its rival. [`holdout`] checks a candidate chosen on one session against a fresh
//! one, so a label is never granted by the session that suggested it.
//!
//! Nothing here grants a name. A candidate is a lead with a reason a tool can check.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

/// Schema of an [`OsEvents`] document.
pub const OS_EVENTS_SCHEMA: &str = "sledgehammer.os-events/1";
/// Schema of a [`Ranking`] report.
pub const LIFECYCLE_SCHEMA: &str = "sledgehammer.lifecycle/1";

/// Default share of event paths a candidate must be on, in basis points.
pub const DEFAULT_MIN_EVENT_BPS: u32 = 9_500;
/// Default share of other paths a candidate may be on, in basis points.
pub const DEFAULT_MAX_OTHER_BPS: u32 = 100;
/// The fewest event paths a ranking accepts. Fewer cannot tell a function that is
/// always there from one that happened to be.
pub const MIN_EVENTS: usize = 5;
/// The fewest control paths a ranking accepts.
pub const MIN_OTHER: usize = 20;

/// One captured call path: start RVAs of game functions, innermost first.
pub type Path = Vec<u32>;

/// What the operating system saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A file written under a save folder.
    Save,
    /// A file read under a save folder.
    Load,
    /// Any other file open: the control set.
    Other,
}

impl EventKind {
    /// The kind as written in documents and on the command line.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Save => "save",
            Self::Load => "load",
            Self::Other => "other",
        }
    }

    /// Parses `save`, `load` or `other`.
    ///
    /// # Errors
    ///
    /// Any other word.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "save" => Ok(Self::Save),
            "load" => Ok(Self::Load),
            "other" => Ok(Self::Other),
            _ => Err(format!("unknown event kind '{s}' (save, load or other)")),
        }
    }
}

/// One event the operating system saw, with the call path at that moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsEvent {
    /// What happened.
    pub kind: EventKind,
    /// Milliseconds since the tap started.
    pub t_ms: u64,
    /// Start RVAs of the game functions on the path, innermost first. Frames outside
    /// the game module are left out.
    pub path: Path,
}

/// The events of one session: `sledgehammer.os-events/1`. Holds RVAs and counts only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsEvents {
    /// [`OS_EVENTS_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the game EXE the RVAs belong to, lower-case hex, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    /// Events that did not fit the tap's buffers, by kind.
    #[serde(default)]
    pub dropped: HashMap<EventKind, u64>,
    /// Every event kept, in the order they happened.
    pub events: Vec<OsEvent>,
}

impl OsEvents {
    /// An empty document for `exe_sha256`.
    #[must_use]
    pub fn new(exe_sha256: Option<String>) -> Self {
        Self {
            schema: OS_EVENTS_SCHEMA.to_owned(),
            exe_sha256,
            dropped: HashMap::new(),
            events: Vec::new(),
        }
    }

    /// Reads and checks a document.
    ///
    /// # Errors
    ///
    /// Malformed JSON, another schema, or an invalid EXE hash.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, String> {
        let doc: Self = serde_json::from_slice(bytes).map_err(|e| format!("os-events: {e}"))?;
        if doc.schema != OS_EVENTS_SCHEMA {
            return Err(format!(
                "os-events: schema '{}' (expected {OS_EVENTS_SCHEMA})",
                doc.schema
            ));
        }
        if let Some(sha) = &doc.exe_sha256 {
            if !sledgehammer_scan::is_valid_sha256(sha) {
                return Err("os-events: exe_sha256 is not a SHA-256".into());
            }
        }
        Ok(doc)
    }

    /// The paths of one kind.
    #[must_use]
    pub fn paths(&self, kind: EventKind) -> Vec<Path> {
        self.events
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.path.clone())
            .collect()
    }

    /// How many events of each kind were kept.
    #[must_use]
    pub fn counts(&self) -> HashMap<EventKind, usize> {
        let mut out = HashMap::new();
        for e in &self.events {
            *out.entry(e.kind).or_default() += 1;
        }
        out
    }
}

/// How strongly one function goes with the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// Start RVA of the function.
    pub func: u32,
    /// Share of event paths that contain it, in basis points.
    pub in_event_bps: u32,
    /// Share of other paths that contain it, in basis points.
    pub in_other_bps: u32,
    /// Average position in the event paths, times 1000. Smaller is nearer the trigger.
    pub depth_milli: u32,
}

/// Functions on almost every event path and almost no other path, nearest the
/// trigger first. The first is the candidate and the second is its rival for the
/// held-out comparison. An empty result means the trigger does not isolate the event.
#[must_use]
pub fn candidates(
    event: &[Path],
    other: &[Path],
    min_event_bps: u32,
    max_other_bps: u32,
) -> Vec<Candidate> {
    if event.is_empty() || other.is_empty() {
        return Vec::new();
    }
    let in_other = presence(other);
    let mut seen_in_event: HashMap<u32, (u32, u64)> = HashMap::new();
    for path in event {
        let mut first_depth: HashMap<u32, usize> = HashMap::new();
        for (depth, func) in path.iter().enumerate() {
            first_depth.entry(*func).or_insert(depth);
        }
        for (func, depth) in first_depth {
            let slot = seen_in_event.entry(func).or_default();
            slot.0 += 1;
            slot.1 += depth as u64;
        }
    }
    let mut out: Vec<Candidate> = seen_in_event
        .into_iter()
        .map(|(func, (paths, depth_sum))| Candidate {
            func,
            in_event_bps: share(paths, event.len()),
            in_other_bps: share(in_other.get(&func).copied().unwrap_or(0), other.len()),
            depth_milli: u32::try_from(depth_sum * 1000 / u64::from(paths)).unwrap_or(u32::MAX),
        })
        .filter(|c| c.in_event_bps >= min_event_bps && c.in_other_bps <= max_other_bps)
        .collect();
    out.sort_by_key(|c| (c.depth_milli, c.func));
    out
}

/// How many paths contain each function (once per path).
fn presence(paths: &[Path]) -> HashMap<u32, u32> {
    let mut seen: HashMap<u32, u32> = HashMap::new();
    for path in paths {
        for func in path.iter().copied().collect::<HashSet<u32>>() {
            *seen.entry(func).or_default() += 1;
        }
    }
    seen
}

fn share(part: u32, whole: usize) -> u32 {
    if whole == 0 {
        return 0;
    }
    u32::try_from(u64::from(part) * 10_000 / whole as u64).unwrap_or(u32::MAX)
}

/// Thresholds for [`rank`] and [`holdout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    /// [`DEFAULT_MIN_EVENT_BPS`] unless set.
    pub min_event_bps: u32,
    /// [`DEFAULT_MAX_OTHER_BPS`] unless set.
    pub max_other_bps: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            min_event_bps: DEFAULT_MIN_EVENT_BPS,
            max_other_bps: DEFAULT_MAX_OTHER_BPS,
        }
    }
}

/// A ranking of one kind of event in one session: `sledgehammer.lifecycle/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ranking {
    /// [`LIFECYCLE_SCHEMA`].
    pub schema: String,
    /// The event ranked.
    pub kind: EventKind,
    /// Event paths used.
    pub events: usize,
    /// Control paths used.
    pub other: usize,
    /// The thresholds applied.
    pub thresholds: Thresholds,
    /// Why there is no candidate, if there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Functions that pass the thresholds, nearest the trigger first.
    pub candidates: Vec<Candidate>,
}

impl Ranking {
    /// The candidate: the first function that passed.
    #[must_use]
    pub fn candidate(&self) -> Option<Candidate> {
        self.candidates.first().copied()
    }

    /// The rival: the second function that passed.
    #[must_use]
    pub fn rival(&self) -> Option<Candidate> {
        self.candidates.get(1).copied()
    }
}

/// Ranks the functions for `kind` in one session. Refuses (an empty ranking with a
/// reason) when there are fewer than [`MIN_EVENTS`] events or [`MIN_OTHER`] controls,
/// or when `kind` is [`EventKind::Other`].
#[must_use]
pub fn rank(doc: &OsEvents, kind: EventKind, thresholds: Thresholds) -> Ranking {
    let event = doc.paths(kind);
    let other = doc.paths(EventKind::Other);
    let refused = if kind == EventKind::Other {
        Some("the control set is not an event".to_owned())
    } else if event.len() < MIN_EVENTS {
        Some(format!(
            "{} {} events (at least {MIN_EVENTS} needed)",
            event.len(),
            kind.as_str()
        ))
    } else if other.len() < MIN_OTHER {
        Some(format!(
            "{} other file opens (at least {MIN_OTHER} needed)",
            other.len()
        ))
    } else {
        None
    };
    let mut found = if refused.is_some() {
        Vec::new()
    } else {
        candidates(
            &event,
            &other,
            thresholds.min_event_bps,
            thresholds.max_other_bps,
        )
    };
    let refused = refused.or_else(|| {
        found
            .is_empty()
            .then(|| "no function is on the event paths and off the others".to_owned())
    });
    if refused.is_some() {
        found.clear();
    }
    Ranking {
        schema: LIFECYCLE_SCHEMA.to_owned(),
        kind,
        events: event.len(),
        other: other.len(),
        thresholds,
        refused,
        candidates: found,
    }
}

/// How a candidate from one session did on a fresh one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holdout {
    /// The event checked.
    pub kind: EventKind,
    /// The function chosen on the training session.
    pub candidate: u32,
    /// The training session's runner-up, if any.
    pub rival: Option<u32>,
    /// The candidate on the test session.
    pub candidate_test: Option<Candidate>,
    /// The rival on the test session.
    pub rival_test: Option<Candidate>,
    /// Event and control paths in the test session.
    pub test_events: usize,
    /// Control paths in the test session.
    pub test_other: usize,
    /// The candidate passed the thresholds on the test session.
    pub passed: bool,
    /// Why it did not pass, if it did not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Checks the training session's candidate on a fresh session. Passes when the test
/// session has enough events and controls and the candidate is on at least
/// `min_event_bps` of its event paths and at most `max_other_bps` of its others.
///
/// # Errors
///
/// The two documents name different EXEs, or the training session has no candidate.
pub fn holdout(
    train: &OsEvents,
    test: &OsEvents,
    kind: EventKind,
    thresholds: Thresholds,
) -> Result<Holdout, String> {
    if let (Some(a), Some(b)) = (&train.exe_sha256, &test.exe_sha256) {
        if !a.eq_ignore_ascii_case(b) {
            return Err("the training and test sessions are of different EXEs".into());
        }
    }
    if train == test {
        return Err("the test session must be a fresh one, not the training session".into());
    }
    let ranking = rank(train, kind, thresholds);
    let Some(candidate) = ranking.candidate() else {
        return Err(format!(
            "no {} candidate on the training session: {}",
            kind.as_str(),
            ranking.refused.unwrap_or_default()
        ));
    };
    let event = test.paths(kind);
    let other = test.paths(EventKind::Other);
    let measure = |func: u32| -> Option<Candidate> {
        if event.is_empty() || other.is_empty() {
            return None;
        }
        let ev = presence(&event);
        let ot = presence(&other);
        let depth: Vec<u64> = event
            .iter()
            .filter_map(|p| p.iter().position(|&f| f == func).map(|d| d as u64))
            .collect();
        let hits = ev.get(&func).copied().unwrap_or(0);
        Some(Candidate {
            func,
            in_event_bps: share(hits, event.len()),
            in_other_bps: share(ot.get(&func).copied().unwrap_or(0), other.len()),
            depth_milli: if depth.is_empty() {
                u32::MAX
            } else {
                u32::try_from(depth.iter().sum::<u64>() * 1000 / depth.len() as u64)
                    .unwrap_or(u32::MAX)
            },
        })
    };
    let candidate_test = measure(candidate.func);
    let rival = ranking.rival().map(|r| r.func);
    let rival_test = rival.and_then(measure);
    let reason = if event.len() < MIN_EVENTS || other.len() < MIN_OTHER {
        Some(format!(
            "the test session has {} {} events and {} other opens (at least {MIN_EVENTS} and {MIN_OTHER} needed)",
            event.len(),
            kind.as_str(),
            other.len()
        ))
    } else {
        match candidate_test {
            Some(c) if c.in_event_bps < thresholds.min_event_bps => Some(format!(
                "on {} of 10000 test event paths (needs {})",
                c.in_event_bps, thresholds.min_event_bps
            )),
            Some(c) if c.in_other_bps > thresholds.max_other_bps => Some(format!(
                "on {} of 10000 test control paths (at most {})",
                c.in_other_bps, thresholds.max_other_bps
            )),
            Some(_) => None,
            None => Some("not measurable on the test session".into()),
        }
    };
    Ok(Holdout {
        kind,
        candidate: candidate.func,
        rival,
        candidate_test,
        rival_test,
        test_events: event.len(),
        test_other: other.len(),
        passed: reason.is_none(),
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WRITE_FILE: u32 = 0x1000; // shared by every file write
    const FLUSH: u32 = 0x2000; // shared by every file write
    const SAVE_BLOCK: u32 = 0x3000; // writes one block of a save
    const SAVE_GAME: u32 = 0x4000; // the function a mod wants
    const AUTOSAVE: u32 = 0x5000; // one of two callers
    const MENU_SAVE: u32 = 0x6000;
    const LOG: u32 = 0x7000;
    const TICK: u32 = 0x8000; // on every path

    fn paths() -> (Vec<Path>, Vec<Path>) {
        let mut saves = Vec::new();
        for i in 0..20 {
            let caller = if i % 2 == 0 { AUTOSAVE } else { MENU_SAVE };
            saves.push(vec![WRITE_FILE, FLUSH, SAVE_BLOCK, SAVE_GAME, caller, TICK]);
        }
        let other = (0..200)
            .map(|_| vec![WRITE_FILE, FLUSH, LOG, TICK])
            .collect();
        (saves, other)
    }

    fn doc(saves: &[Path], other: &[Path]) -> OsEvents {
        let mut d = OsEvents::new(Some("ab".repeat(32)));
        let mut t = 0;
        for (kind, set) in [(EventKind::Save, saves), (EventKind::Other, other)] {
            for p in set {
                t += 1;
                d.events.push(OsEvent {
                    kind,
                    t_ms: t,
                    path: p.clone(),
                });
            }
        }
        d
    }

    #[test]
    fn the_nearest_function_specific_to_the_event_comes_first() {
        let (saves, other) = paths();
        let got = candidates(&saves, &other, 9500, 100);
        let funcs: Vec<u32> = got.iter().map(|c| c.func).collect();
        // Shared I/O helpers and the frame tick are out. The two callers each cover
        // half the saves, so they are out too.
        assert_eq!(funcs, [SAVE_BLOCK, SAVE_GAME]);
        assert_eq!(got[0].in_event_bps, 10_000);
        assert_eq!(got[0].in_other_bps, 0);
        assert_eq!(got[0].depth_milli, 2000);
    }

    #[test]
    fn a_trigger_that_does_not_isolate_the_event_gives_nothing() {
        let (saves, _) = paths();
        // Every other path also goes through the save code: nothing is specific.
        let other: Vec<Path> = saves.clone();
        assert!(candidates(&saves, &other, 9500, 100).is_empty());
        assert!(candidates(&saves, &[], 9500, 100).is_empty());
        assert!(candidates(&[], &saves, 9500, 100).is_empty());
    }

    #[test]
    fn recursion_counts_a_function_once_per_path() {
        let event = vec![vec![1, 2, 2, 2, 3]; 4];
        let other = vec![vec![9, 3]; 4];
        let got = candidates(&event, &other, 10_000, 0);
        assert_eq!(
            got.iter()
                .map(|c| (c.func, c.in_event_bps))
                .collect::<Vec<_>>(),
            [(1, 10_000), (2, 10_000)]
        );
    }

    #[test]
    fn rank_names_candidate_and_rival_and_refuses_thin_sessions() {
        let (saves, other) = paths();
        let r = rank(&doc(&saves, &other), EventKind::Save, Thresholds::default());
        assert_eq!(r.candidate().map(|c| c.func), Some(SAVE_BLOCK));
        assert_eq!(r.rival().map(|c| c.func), Some(SAVE_GAME));
        assert!(r.refused.is_none());

        let thin = rank(
            &doc(&saves[..3], &other),
            EventKind::Save,
            Thresholds::default(),
        );
        assert!(thin.candidates.is_empty());
        assert!(thin.refused.unwrap().contains("3 save events"));

        let no_loads = rank(&doc(&saves, &other), EventKind::Load, Thresholds::default());
        assert!(no_loads.candidates.is_empty());
        assert!(rank(
            &doc(&saves, &other),
            EventKind::Other,
            Thresholds::default()
        )
        .refused
        .is_some());
    }

    #[test]
    fn a_candidate_must_hold_on_a_fresh_session() {
        let (saves, other) = paths();
        let train = doc(&saves, &other);
        let mut fresh_saves = saves.clone();
        fresh_saves.truncate(12);
        let test = doc(&fresh_saves, &other[..150]);
        let h = holdout(&train, &test, EventKind::Save, Thresholds::default()).unwrap();
        assert!(h.passed, "{h:?}");
        assert_eq!((h.candidate, h.rival), (SAVE_BLOCK, Some(SAVE_GAME)));
        assert_eq!(h.candidate_test.unwrap().in_event_bps, 10_000);

        // On the fresh session the "save block" also runs on every log write: the
        // training session's choice was an accident and the check says so.
        let leaky: Vec<Path> = (0..100)
            .map(|_| vec![WRITE_FILE, SAVE_BLOCK, LOG, TICK])
            .collect();
        let test = doc(&saves[..10], &leaky);
        let h = holdout(&train, &test, EventKind::Save, Thresholds::default()).unwrap();
        assert!(!h.passed);
        assert!(h.reason.unwrap().contains("control paths"));

        // The training session itself is never its own test.
        assert!(holdout(&train, &train, EventKind::Save, Thresholds::default()).is_err());
        let mut other_exe = test.clone();
        other_exe.exe_sha256 = Some("cd".repeat(32));
        assert!(holdout(&train, &other_exe, EventKind::Save, Thresholds::default()).is_err());
    }

    #[test]
    fn documents_round_trip_and_are_checked() {
        let (saves, other) = paths();
        let d = doc(&saves[..2], &other[..2]);
        let bytes = serde_json::to_vec(&d).unwrap();
        assert_eq!(OsEvents::from_slice(&bytes).unwrap(), d);
        let mut bad = d.clone();
        bad.schema = "sledgehammer.os-events/2".into();
        assert!(OsEvents::from_slice(&serde_json::to_vec(&bad).unwrap()).is_err());
        let mut bad = d;
        bad.exe_sha256 = Some("x".into());
        assert!(OsEvents::from_slice(&serde_json::to_vec(&bad).unwrap()).is_err());
        assert!(OsEvents::from_slice(
            br#"{"schema":"sledgehammer.os-events/1","events":[],"extra":1}"#
        )
        .is_err());
    }
}
