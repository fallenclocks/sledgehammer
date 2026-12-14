//! Narration trials: the label of a trial comes from speech, its time from a marker
//! (`sledgehammer.trial-plan/1`, `sledgehammer.trial-shortlist/1`,
//! `sledgehammer.trial-verdict/1`).
//!
//! A person plays and says what they did, from a small fixed vocabulary. Speech is
//! precise about *what* happened and poor about *when*: people speak half a second
//! to three seconds before or after they act, and recognisers' timestamps drift. So
//! the time of a trial comes from a marker on the trace clock (a marker event such as
//! a "now" key or a play-script step, or an input edge), and a spoken word only
//! labels the marker it snaps to.
//!
//! The protocol is mechanical:
//!
//! 1. A [`TrialPlan`] fixes everything in advance: the outcome, its words by role
//!    (successes, matched negatives, competing actions), the marker source, the lag
//!    from marker to outcome and its spread, the windows, the snapping rule, the
//!    trial counts, the permutation rounds and the seed. Its hash
//!    ([`TrialPlan::sha256`]) is written into every result.
//! 2. [`snap`] attaches each label to the one marker in reach. A label with two
//!    markers in reach, and every label of a marker that two labels reach, is
//!    dropped. [`calibrate_snap`] replaces the fixed reach with the speaker's own
//!    median offset plus or minus three median absolute deviations.
//! 3. [`discover`] scores every function on the discovery sessions: the share of
//!    successes whose window it ran in, minus the larger share of the two rival roles.
//!    A candidate must beat the 95th percentile of the best score any function reaches
//!    with shuffled labels ([`family_threshold`]), and keep at least half of its
//!    score when every window moves by 100 ms. The result is a frozen short list with
//!    its rivals and the lag it estimated.
//! 4. [`confirm`] tests only that list on sessions the discovery never saw, with the
//!    same plan. Only its verdict is reported.
//!
//! With five trials per role there are only 3,003 ways to pick which five of fifteen
//! trials are the successes, so among a hundred thousand functions some fit perfectly
//! by chance: five trials can confirm a frozen list, they cannot search.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sledgehammer_trace::narration::NarrationTranscript;
use sledgehammer_trace::Trace;

/// Schema of a trial plan.
pub const TRIAL_PLAN_SCHEMA: &str = "sledgehammer.trial-plan/1";
/// Schema of a discovery short list.
pub const TRIAL_SHORTLIST_SCHEMA: &str = "sledgehammer.trial-shortlist/1";
/// Schema of a confirmation verdict.
pub const TRIAL_VERDICT_SCHEMA: &str = "sledgehammer.trial-verdict/1";

/// Shifts tried for stability, in milliseconds.
pub const STABILITY_SHIFTS_MS: [i64; 4] = [-200, -100, 100, 200];

/// What a trial is, for the outcome under test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The outcome happened.
    Success,
    /// The same input in a state where it does nothing (removes the input path).
    Negative,
    /// A different action of the same kind (removes "some menu opened").
    Competing,
}

const ROLES: [Role; 3] = [Role::Success, Role::Negative, Role::Competing];

/// Where markers come from on the trace clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerSource {
    /// Trace event kinds that are markers (a "now" key, a play-script step).
    #[serde(default = "default_marker_kinds")]
    pub event_kinds: Vec<String>,
    /// Keys whose press is a marker (virtual-key codes, `0x1000 + n` for buttons).
    #[serde(default)]
    pub keys: Vec<u32>,
}

fn default_marker_kinds() -> Vec<String> {
    vec!["marker".into()]
}

/// Where a label may find its marker: `[label + center - half, label + center + half]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snap {
    /// Expected marker time minus label time.
    pub center_ms: i64,
    /// Half the width of the reach.
    pub half_width_ms: u64,
}

impl Default for Snap {
    fn default() -> Self {
        Self {
            center_ms: 0,
            half_width_ms: 3000,
        }
    }
}

/// Everything fixed before the test session. A result whose plan changed afterwards
/// does not count.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialPlan {
    /// Always [`TRIAL_PLAN_SCHEMA`].
    pub schema: String,
    /// The outcome under test, for example `map_opened`.
    pub outcome: String,
    /// Words that label a success.
    pub success: Vec<String>,
    /// Words that label a matched negative.
    pub negative: Vec<String>,
    /// Words that label a competing action.
    pub competing: Vec<String>,
    /// Where markers come from.
    pub markers: MarkerSource,
    /// Outcome time minus marker time, measured once in a calibration block.
    pub lag_ms: u64,
    /// The spread of that lag: the window grows by it on both sides.
    #[serde(default)]
    pub lag_spread_ms: u64,
    /// Window before the outcome.
    #[serde(default = "default_window_ms")]
    pub pre_ms: u64,
    /// Window after the outcome.
    #[serde(default = "default_window_ms")]
    pub post_ms: u64,
    /// How labels snap to markers.
    #[serde(default)]
    pub snap: Snap,
    /// Fewest usable trials per role.
    #[serde(default = "default_min_trials")]
    pub min_trials_per_role: usize,
    /// Label shuffles for the family threshold.
    #[serde(default = "default_rounds")]
    pub rounds: usize,
    /// Most candidates frozen by discovery.
    #[serde(default = "default_shortlist")]
    pub shortlist: usize,
    /// Lowest margin a confirmed function may have, whatever the threshold says.
    #[serde(default = "default_min_margin")]
    pub min_margin: f64,
    /// Read the innermost sampled function of each window instead of whole stacks.
    #[serde(default)]
    pub leaf_only: bool,
    /// Seed of the label shuffles.
    pub seed: u64,
}

const fn default_window_ms() -> u64 {
    500
}
const fn default_min_trials() -> usize {
    5
}
const fn default_rounds() -> usize {
    1000
}
const fn default_shortlist() -> usize {
    10
}
const fn default_min_margin() -> f64 {
    0.5
}

impl TrialPlan {
    /// Parses and checks a plan.
    ///
    /// # Errors
    /// Not JSON of this schema, an empty role, a word in two roles, or limits that
    /// make no sense.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let plan: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("not a trial plan: {e}"))?;
        plan.check()?;
        Ok(plan)
    }

    fn check(&self) -> Result<(), String> {
        if self.schema != TRIAL_PLAN_SCHEMA {
            return Err(format!("schema must be {TRIAL_PLAN_SCHEMA}"));
        }
        let mut seen = BTreeSet::new();
        for (role, words) in self.words() {
            if words.is_empty() {
                return Err(format!("no {role:?} words: every role needs at least one"));
            }
            for w in words {
                let n = normalise(w);
                if n.is_empty() || n.contains(' ') {
                    return Err(format!("word {w:?} must be one word"));
                }
                if !seen.insert(n) {
                    return Err(format!("word {w:?} is listed twice"));
                }
            }
        }
        if self.markers.event_kinds.is_empty() && self.markers.keys.is_empty() {
            return Err("markers: name at least one event kind or key".into());
        }
        if self.min_trials_per_role == 0 || self.rounds < 20 || self.shortlist == 0 {
            return Err(
                "min_trials_per_role, shortlist must be positive and rounds at least 20".into(),
            );
        }
        if !(0.0..=1.0).contains(&self.min_margin) {
            return Err("min_margin must be between 0 and 1".into());
        }
        Ok(())
    }

    fn words(&self) -> [(Role, &[String]); 3] {
        [
            (Role::Success, &self.success),
            (Role::Negative, &self.negative),
            (Role::Competing, &self.competing),
        ]
    }

    /// The role a recognised word labels, on a near-exact match: equal after
    /// normalising, or one edit away for words of five letters or more.
    #[must_use]
    pub fn role_of(&self, token: &str) -> Option<(Role, String)> {
        let token = normalise(token);
        let mut found = None;
        for (role, words) in self.words() {
            for w in words {
                let w = normalise(w);
                let near = w == token || (w.chars().count() >= 5 && within_one_edit(&w, &token));
                if near {
                    if found.is_some() {
                        return None;
                    }
                    found = Some((role, w));
                }
            }
        }
        found
    }

    /// Lowercase hex SHA-256 of the plan in canonical form (field order fixed, no
    /// whitespace): what every result carries.
    #[must_use]
    pub fn sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        hex(&Sha256::digest(&bytes))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase, letters and digits only, words separated by one space.
fn normalise(text: &str) -> String {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn within_one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if long.len() - short.len() > 1 {
        return false;
    }
    let (mut i, mut j, mut edits) = (0, 0, 0);
    while i < short.len() && j < long.len() {
        if short[i] == long[j] {
            i += 1;
            j += 1;
            continue;
        }
        edits += 1;
        if edits > 1 {
            return false;
        }
        if short.len() == long.len() {
            i += 1;
        }
        j += 1;
    }
    edits + (long.len() - j) + (short.len() - i) <= 1
}

/// A spoken word of the vocabulary, at the time the recogniser put it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    /// Trace time of the segment's start.
    pub t_ms: u64,
    /// The vocabulary word.
    pub word: String,
    /// What it labels.
    pub role: Role,
}

/// The labels of a transcript: a segment labels a trial when exactly one of its
/// words is in the vocabulary. Anything else the recogniser heard is ignored.
#[must_use]
pub fn labels(plan: &TrialPlan, transcript: &NarrationTranscript) -> Vec<Label> {
    transcript
        .segments
        .iter()
        .filter_map(|s| {
            let hits: Vec<(Role, String)> = normalise(&s.text)
                .split(' ')
                .filter_map(|t| plan.role_of(t))
                .collect();
            match hits.as_slice() {
                [(role, word)] => Some(Label {
                    t_ms: s.start_ms,
                    word: word.clone(),
                    role: *role,
                }),
                _ => None,
            }
        })
        .collect()
}

/// Marker times of a trace, sorted.
#[must_use]
pub fn markers(plan: &TrialPlan, trace: &Trace) -> Vec<u64> {
    let mut out: Vec<u64> = trace
        .events
        .iter()
        .filter(|e| plan.markers.event_kinds.contains(&e.kind))
        .map(|e| e.t)
        .chain(
            trace
                .inputs
                .iter()
                .filter(|i| i.down && plan.markers.keys.contains(&i.key))
                .map(|i| i.t),
        )
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// One usable trial: a label snapped to its marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trial {
    /// Marker time: the time of the trial.
    pub marker_ms: u64,
    /// When the word was heard (never used as a time).
    pub label_ms: u64,
    /// The word.
    pub word: String,
    /// Its role.
    pub role: Role,
}

/// What snapping kept and dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapped {
    /// The trials, by marker time.
    pub trials: Vec<Trial>,
    /// Labels with no marker in reach.
    pub no_marker: usize,
    /// Labels with two or more markers in reach.
    pub two_markers: usize,
    /// Labels dropped because another label reached the same marker.
    pub shared_marker: usize,
}

/// Attaches each label to the one marker in its reach.
#[must_use]
pub fn snap(snap: Snap, labels: &[Label], markers: &[u64]) -> Snapped {
    let mut out = Snapped::default();
    let reach = |l: &Label| {
        let at = i128::from(l.t_ms) + i128::from(snap.center_ms);
        let half = i128::from(snap.half_width_ms);
        markers
            .iter()
            .copied()
            .filter(move |m| (i128::from(*m) - at).abs() <= half)
    };
    let mut by_marker: BTreeMap<u64, Vec<&Label>> = BTreeMap::new();
    for l in labels {
        let found: Vec<u64> = reach(l).take(2).collect();
        match found.as_slice() {
            [] => out.no_marker += 1,
            [m] => by_marker.entry(*m).or_default().push(l),
            _ => out.two_markers += 1,
        }
    }
    for (marker_ms, ls) in by_marker {
        if let [l] = ls.as_slice() {
            out.trials.push(Trial {
                marker_ms,
                label_ms: l.t_ms,
                word: l.word.clone(),
                role: l.role,
            });
        } else {
            out.shared_marker += ls.len();
        }
    }
    out
}

/// The speaker's own reach, from the trials of a calibration block: median of
/// (marker - label), plus or minus three median absolute deviations (at least 100 ms).
///
/// # Errors
/// Fewer than five trials.
pub fn calibrate_snap(trials: &[Trial]) -> Result<Snap, String> {
    if trials.len() < 5 {
        return Err(format!(
            "calibration needs at least 5 snapped trials, got {}",
            trials.len()
        ));
    }
    let offsets: Vec<i64> = trials
        .iter()
        .map(|t| {
            i64::try_from(t.marker_ms).unwrap_or(i64::MAX)
                - i64::try_from(t.label_ms).unwrap_or(i64::MAX)
        })
        .collect();
    let center = median(&offsets);
    let deviations: Vec<i64> = offsets.iter().map(|o| (o - center).abs()).collect();
    let mad = median(&deviations).unsigned_abs();
    Ok(Snap {
        center_ms: center,
        half_width_ms: (3 * mad).max(100),
    })
}

fn median(values: &[i64]) -> i64 {
    let mut v = values.to_vec();
    v.sort_unstable();
    match v.len() {
        0 => 0,
        n if n % 2 == 1 => v[n / 2],
        n => (v[n / 2 - 1] + v[n / 2]) / 2,
    }
}

/// One recorded session: a trace, the transcript of what was said, and the hash of
/// the trace file (so confirmation can refuse discovery's sessions).
pub struct Session<'a> {
    /// The trace.
    pub trace: &'a Trace,
    /// SHA-256 of the trace file.
    pub trace_sha256: String,
    /// The transcript, on the trace clock.
    pub transcript: &'a NarrationTranscript,
}

/// Trials per role.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleCounts {
    /// Successes.
    pub success: usize,
    /// Matched negatives.
    pub negative: usize,
    /// Competing actions.
    pub competing: usize,
}

impl RoleCounts {
    fn of(roles: &[Role]) -> Self {
        let n = |r: Role| roles.iter().filter(|x| **x == r).count();
        Self {
            success: n(Role::Success),
            negative: n(Role::Negative),
            competing: n(Role::Competing),
        }
    }

    const fn min(&self) -> usize {
        let m = if self.success < self.negative {
            self.success
        } else {
            self.negative
        };
        if m < self.competing {
            m
        } else {
            self.competing
        }
    }
}

/// Which functions ran in which trial's window, as one bit set per function.
struct Seen {
    functions: Vec<u32>,
    masks: Vec<Vec<u64>>,
    roles: Vec<Role>,
}

fn bit_words(n: usize) -> usize {
    n.div_ceil(64)
}

/// Builds the table for every trial of every session with the outcome `lag + shift`
/// after each marker. `only` limits it to some functions.
fn seen(
    plan: &TrialPlan,
    trials: &[(&Trace, Trial)],
    lag_ms: u64,
    shift_ms: i64,
    only: Option<&BTreeSet<u32>>,
) -> Seen {
    let n = trials.len();
    let mut per: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let widen = plan.lag_spread_ms;
    for (i, (trace, trial)) in trials.iter().enumerate() {
        let outcome = i128::from(trial.marker_ms) + i128::from(lag_ms) + i128::from(shift_ms);
        let lo = outcome - i128::from(plan.pre_ms + widen);
        let hi = outcome + i128::from(plan.post_ms + widen);
        let mut here: HashSet<u32> = HashSet::new();
        for w in &trace.windows {
            let (ws, we) = (
                i128::from(w.t),
                i128::from(w.t) + i128::from(trace.window_ms.max(1)),
            );
            if we <= lo || ws >= hi {
                continue;
            }
            let list = if plan.leaf_only { &w.leaf } else { &w.hits };
            here.extend(list.iter().map(|(f, _)| *f));
        }
        for f in here {
            if only.is_some_and(|o| !o.contains(&f)) {
                continue;
            }
            per.entry(f).or_insert_with(|| vec![0; bit_words(n)])[i / 64] |= 1 << (i % 64);
        }
    }
    let (functions, masks) = per.into_iter().unzip();
    Seen {
        functions,
        masks,
        roles: trials.iter().map(|(_, t)| t.role).collect(),
    }
}

/// Bit sets of the trials of each role.
fn role_masks(roles: &[Role]) -> [Vec<u64>; 3] {
    let mut out = [
        vec![0u64; bit_words(roles.len())],
        vec![0u64; bit_words(roles.len())],
        vec![0u64; bit_words(roles.len())],
    ];
    for (i, r) in roles.iter().enumerate() {
        let k = ROLES.iter().position(|x| x == r).unwrap_or(0);
        out[k][i / 64] |= 1 << (i % 64);
    }
    out
}

/// Margin of the successes over the better rival role: the share of successes whose
/// window the function ran in, minus the larger share of negatives or competing
/// actions.
fn score(mask: &[u64], roles: &[Vec<u64>; 3], counts: &[u32; 3]) -> f64 {
    let rate = |k: usize| {
        let hit: u32 = mask
            .iter()
            .zip(&roles[k])
            .map(|(a, b)| (a & b).count_ones())
            .sum();
        f64::from(hit) / f64::from(counts[k].max(1))
    };
    rate(0) - rate(1).max(rate(2))
}

fn counts_of(roles: &[Vec<u64>; 3]) -> [u32; 3] {
    let c = |k: usize| roles[k].iter().map(|w| w.count_ones()).sum();
    [c(0), c(1), c(2)]
}

/// A small deterministic generator (SplitMix64), so a plan's seed reproduces its
/// threshold.
struct SplitMix(u64);

impl SplitMix {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = usize::try_from(self.next() % (i as u64 + 1)).unwrap_or(0);
            v.swap(i, j);
        }
    }
}

/// The score a function must beat so that, with labels that carry no information,
/// the best of all functions in `masks` beats it only once in twenty: the 95th
/// percentile of the best score over `rounds` shuffles of the roles.
fn family_threshold(masks: &[Vec<u64>], roles: &[Role], rounds: usize, seed: u64) -> f64 {
    if masks.is_empty() {
        return 1.0;
    }
    let mut rng = SplitMix(seed);
    let mut shuffled = roles.to_vec();
    let mut best: Vec<f64> = (0..rounds)
        .map(|_| {
            rng.shuffle(&mut shuffled);
            let rm = role_masks(&shuffled);
            let counts = counts_of(&rm);
            masks
                .iter()
                .map(|m| score(m, &rm, &counts))
                .fold(f64::MIN, f64::max)
        })
        .collect();
    best.sort_by(f64::total_cmp);
    best[(rounds * 95 / 100).min(rounds - 1)]
}

/// One function on the short list, or one of its rivals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scored {
    /// Function RVA.
    pub rva: u32,
    /// Its margin on the trials.
    pub score: f64,
    /// Its margin with every window moved, by shift in milliseconds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shifted: Vec<(i64, f64)>,
}

/// What discovery froze. Confirmation tests these functions and nothing else.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Shortlist {
    /// Always [`TRIAL_SHORTLIST_SCHEMA`].
    pub schema: String,
    /// Hash of the plan it was made under.
    pub plan_sha256: String,
    /// The plan's outcome.
    pub outcome: String,
    /// SHA-256 of the EXE the RVAs belong to.
    pub exe_sha256: String,
    /// The trace files discovery read: confirmation refuses them.
    pub discovery_traces: Vec<String>,
    /// Usable discovery trials.
    pub trials: RoleCounts,
    /// The family threshold the candidates beat.
    pub threshold: f64,
    /// The lag discovery estimated from the candidates (marker to outcome), frozen
    /// for confirmation. The plan's lag when there is no candidate.
    pub lag_ms: u64,
    /// Candidates, best first.
    pub candidates: Vec<Scored>,
    /// The best functions that did not make the list: a confirmed candidate must beat
    /// them on the fresh trials too.
    pub rivals: Vec<Scored>,
    /// Functions over the threshold that fell apart when the windows moved.
    pub unstable: usize,
}

/// Trials with the trace each came from.
type TraceTrials<'s> = Vec<(&'s Trace, Trial)>;

/// Snaps every session's labels to its markers and returns the trials with the
/// trace each came from.
fn session_trials<'s>(
    plan: &TrialPlan,
    sessions: &'s [Session<'s>],
) -> Result<(TraceTrials<'s>, String), String> {
    let exe = sessions
        .first()
        .map(|s| s.trace.exe_sha256.clone())
        .ok_or("no session")?;
    let mut out = Vec::new();
    for s in sessions {
        if !s.trace.exe_sha256.eq_ignore_ascii_case(&exe) {
            return Err("sessions of two different EXEs: candidates are RVAs of one build".into());
        }
        let snapped = snap(
            plan.snap,
            &labels(plan, s.transcript),
            &markers(plan, s.trace),
        );
        out.extend(snapped.trials.into_iter().map(|t| (s.trace, t)));
    }
    Ok((out, exe))
}

fn enough(plan: &TrialPlan, counts: RoleCounts) -> Result<(), String> {
    if counts.min() < plan.min_trials_per_role {
        return Err(format!(
            "too few usable trials: {} successes, {} negatives, {} competing; the plan needs {} of each",
            counts.success, counts.negative, counts.competing, plan.min_trials_per_role
        ));
    }
    Ok(())
}

/// Median of (time of the function's sampled window nearest the expected outcome -
/// marker) over the success trials it ran in.
fn estimate_lag(plan: &TrialPlan, trials: &[(&Trace, Trial)], rva: u32) -> Option<u64> {
    let mut lags = Vec::new();
    for (trace, t) in trials.iter().filter(|(_, t)| t.role == Role::Success) {
        let expected = i128::from(t.marker_ms) + i128::from(plan.lag_ms);
        let reach = i128::from(plan.pre_ms + plan.post_ms + plan.lag_spread_ms + 200);
        let list = |w: &sledgehammer_trace::Window| {
            if plan.leaf_only {
                w.leaf.clone()
            } else {
                w.hits.clone()
            }
        };
        let best = trace
            .windows
            .iter()
            .filter(|w| list(w).iter().any(|(f, _)| *f == rva))
            .map(|w| i128::from(w.t) + i128::from(trace.window_ms) / 2)
            .filter(|mid| (mid - expected).abs() <= reach)
            .min_by_key(|mid| (mid - expected).abs())?;
        lags.push(i64::try_from(best - i128::from(t.marker_ms)).ok()?);
    }
    (!lags.is_empty()).then(|| u64::try_from(median(&lags).max(0)).unwrap_or(0))
}

/// Discovery: scores every function, keeps those over the family threshold that are
/// stable under shifted windows, and freezes the best of them with their rivals.
///
/// # Errors
/// No session, sessions of two EXEs, or too few trials of a role.
pub fn discover(plan: &TrialPlan, sessions: &[Session<'_>]) -> Result<Shortlist, String> {
    let (trials, exe) = session_trials(plan, sessions)?;
    let roles: Vec<Role> = trials.iter().map(|(_, t)| t.role).collect();
    let counts = RoleCounts::of(&roles);
    enough(plan, counts)?;
    let table = seen(plan, &trials, plan.lag_ms, 0, None);
    let rm = role_masks(&table.roles);
    let rc = counts_of(&rm);
    let threshold = family_threshold(&table.masks, &table.roles, plan.rounds, plan.seed);
    let mut scored: Vec<Scored> = table
        .functions
        .iter()
        .zip(&table.masks)
        .map(|(f, m)| Scored {
            rva: *f,
            score: score(m, &rm, &rc),
            shifted: Vec::new(),
        })
        .collect();
    scored.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.rva.cmp(&b.rva)));
    let over: Vec<Scored> = scored
        .iter()
        .filter(|s| s.score > threshold)
        .cloned()
        .collect();
    // Stability: the same scores with every window moved.
    let wanted: BTreeSet<u32> = over.iter().map(|s| s.rva).collect();
    let mut shifted: BTreeMap<u32, Vec<(i64, f64)>> = BTreeMap::new();
    for shift in STABILITY_SHIFTS_MS {
        let t = seen(plan, &trials, plan.lag_ms, shift, Some(&wanted));
        let rm = role_masks(&t.roles);
        let rc = counts_of(&rm);
        for (f, m) in t.functions.iter().zip(&t.masks) {
            shifted
                .entry(*f)
                .or_default()
                .push((shift, score(m, &rm, &rc)));
        }
    }
    let mut candidates = Vec::new();
    let mut unstable = 0;
    for mut s in over {
        let moved = shifted.remove(&s.rva).unwrap_or_default();
        let at = |d: i64| moved.iter().find(|(x, _)| *x == d).map_or(0.0, |(_, v)| *v);
        let stable = at(-100) >= s.score / 2.0 && at(100) >= s.score / 2.0;
        s.shifted = STABILITY_SHIFTS_MS.iter().map(|d| (*d, at(*d))).collect();
        if stable {
            candidates.push(s);
        } else {
            unstable += 1;
        }
    }
    candidates.truncate(plan.shortlist);
    let listed: BTreeSet<u32> = candidates.iter().map(|c| c.rva).collect();
    let rivals: Vec<Scored> = scored
        .into_iter()
        .filter(|s| !listed.contains(&s.rva))
        .take(3)
        .collect();
    let lag_ms = candidates
        .first()
        .and_then(|c| estimate_lag(plan, &trials, c.rva))
        .unwrap_or(plan.lag_ms);
    Ok(Shortlist {
        schema: TRIAL_SHORTLIST_SCHEMA.into(),
        plan_sha256: plan.sha256(),
        outcome: plan.outcome.clone(),
        exe_sha256: exe,
        discovery_traces: sessions.iter().map(|s| s.trace_sha256.clone()).collect(),
        trials: counts,
        threshold,
        lag_ms,
        candidates,
        rivals,
        unstable,
    })
}

/// What confirmation concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// At least one frozen candidate beat the threshold, its rivals and the minimum
    /// margin on fresh trials.
    Confirmed,
    /// None did.
    NotConfirmed,
}

/// One frozen candidate on the fresh trials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateVerdict {
    /// Function RVA.
    pub rva: u32,
    /// Its margin on the confirmation trials.
    pub score: f64,
    /// Whether it is confirmed.
    pub confirmed: bool,
}

/// The confirmation verdict: the only result a session reports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrialVerdict {
    /// Always [`TRIAL_VERDICT_SCHEMA`].
    pub schema: String,
    /// Hash of the plan, equal to the short list's.
    pub plan_sha256: String,
    /// The outcome.
    pub outcome: String,
    /// SHA-256 of the EXE.
    pub exe_sha256: String,
    /// The trace files confirmation read.
    pub confirmation_traces: Vec<String>,
    /// Usable confirmation trials.
    pub trials: RoleCounts,
    /// Threshold over the frozen family (candidates and rivals).
    pub threshold: f64,
    /// The best rival's margin on the fresh trials.
    pub best_rival: f64,
    /// Each candidate.
    pub candidates: Vec<CandidateVerdict>,
    /// The verdict.
    pub verdict: Outcome,
}

/// Confirmation: tests the frozen list on sessions discovery never read.
///
/// # Errors
/// The plan is not the one the list was made under, a session is one discovery read
/// or of another EXE, or too few trials of a role.
pub fn confirm(
    plan: &TrialPlan,
    list: &Shortlist,
    sessions: &[Session<'_>],
) -> Result<TrialVerdict, String> {
    if list.schema != TRIAL_SHORTLIST_SCHEMA {
        return Err(format!("the short list must be {TRIAL_SHORTLIST_SCHEMA}"));
    }
    if plan.sha256() != list.plan_sha256 {
        return Err(
            "the plan changed after discovery: a result under another plan does not count".into(),
        );
    }
    if let Some(s) = sessions.iter().find(|s| {
        list.discovery_traces
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&s.trace_sha256))
    }) {
        return Err(format!(
            "trace {} was read by discovery: confirmation needs fresh sessions",
            s.trace_sha256
        ));
    }
    let (trials, exe) = session_trials(plan, sessions)?;
    if !exe.eq_ignore_ascii_case(&list.exe_sha256) {
        return Err("the confirmation sessions are of another EXE than the short list".into());
    }
    let roles: Vec<Role> = trials.iter().map(|(_, t)| t.role).collect();
    let counts = RoleCounts::of(&roles);
    enough(plan, counts)?;
    let family: BTreeSet<u32> = list
        .candidates
        .iter()
        .chain(&list.rivals)
        .map(|s| s.rva)
        .collect();
    let table = seen(plan, &trials, list.lag_ms, 0, Some(&family));
    let rm = role_masks(&roles);
    let rc = counts_of(&rm);
    let empty = vec![0u64; bit_words(trials.len())];
    let mut masks: Vec<Vec<u64>> = family
        .iter()
        .map(|f| {
            table
                .functions
                .iter()
                .position(|x| x == f)
                .map_or_else(|| empty.clone(), |i| table.masks[i].clone())
        })
        .collect();
    let threshold = family_threshold(&masks, &roles, plan.rounds, plan.seed ^ 0xC0F1_F1A7);
    let of = |rva: u32, masks: &[Vec<u64>]| {
        family
            .iter()
            .position(|f| *f == rva)
            .map_or(0.0, |i| score(&masks[i], &rm, &rc))
    };
    let best_rival = list
        .rivals
        .iter()
        .map(|r| of(r.rva, &masks))
        .fold(0.0, f64::max);
    let candidates: Vec<CandidateVerdict> = list
        .candidates
        .iter()
        .map(|c| {
            let s = of(c.rva, &masks);
            CandidateVerdict {
                rva: c.rva,
                score: s,
                confirmed: s > threshold && s > best_rival && s >= plan.min_margin,
            }
        })
        .collect();
    masks.clear();
    let verdict = if candidates.iter().any(|c| c.confirmed) {
        Outcome::Confirmed
    } else {
        Outcome::NotConfirmed
    };
    Ok(TrialVerdict {
        schema: TRIAL_VERDICT_SCHEMA.into(),
        plan_sha256: list.plan_sha256.clone(),
        outcome: plan.outcome.clone(),
        exe_sha256: exe,
        confirmation_traces: sessions.iter().map(|s| s.trace_sha256.clone()).collect(),
        trials: counts,
        threshold,
        best_rival,
        candidates,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use sledgehammer_trace::narration::NarrationSegment;
    use sledgehammer_trace::{Event, Window};

    use super::*;

    const PLANTED: u32 = 0x0004_2420;
    const NOISE: u32 = 400;
    const WINDOW_MS: u64 = 100;

    fn plan() -> TrialPlan {
        TrialPlan::parse(
            br#"{
              "schema": "sledgehammer.trial-plan/1",
              "outcome": "map_opened",
              "success": ["map"],
              "negative": ["nothing"],
              "competing": ["journal", "satchel"],
              "markers": { "event_kinds": ["marker"] },
              "lag_ms": 600,
              "lag_spread_ms": 100,
              "rounds": 200,
              "seed": 7
            }"#,
        )
        .unwrap()
    }

    /// A session: `per_role` trials of each role in random order, one every 8 s, a
    /// marker at each, the word spoken up to 1.5 s before or after it. The planted
    /// function runs `planted_lag` ms after each success marker; 400 noise functions
    /// each run in a random 30% of windows.
    struct Made {
        trace: Trace,
        transcript: NarrationTranscript,
    }

    fn session(seed: u64, per_role: usize, planted_lag: u64, random_labels: bool) -> Made {
        let mut rng = SplitMix(seed);
        let mut roles: Vec<(Role, &str)> = Vec::new();
        for _ in 0..per_role {
            roles.push((Role::Success, "map"));
            roles.push((Role::Negative, "nothing"));
            roles.push((
                Role::Competing,
                if rng.next().is_multiple_of(2) {
                    "journal"
                } else {
                    "satchel"
                },
            ));
        }
        rng.shuffle(&mut roles);
        let duration = 8000 * (roles.len() as u64 + 1);
        let mut windows = Vec::new();
        let mut events = Vec::new();
        let mut segments = Vec::new();
        let mut planted_at = Vec::new();
        for (i, (role, _)) in roles.iter().enumerate() {
            let marker = 4000 + 8000 * i as u64;
            events.push(Event {
                t: marker,
                kind: "marker".into(),
                detail: String::new(),
            });
            if *role == Role::Success {
                planted_at.push(marker + planted_lag);
            }
        }
        let mut words: Vec<&str> = roles.iter().map(|(_, w)| *w).collect();
        if random_labels {
            rng.shuffle(&mut words);
        }
        for (i, w) in words.iter().enumerate() {
            let marker = 4000 + 8000 * i as u64;
            let offset = (rng.next() % 3000) as i64 - 1500;
            let t = u64::try_from(marker as i64 + offset).unwrap();
            segments.push(NarrationSegment {
                start_ms: t,
                end_ms: t + 400,
                text: format!("ok {w}"),
                confidence: None,
            });
        }
        let mut t = 0;
        while t < duration {
            let mut hits: Vec<(u32, u32)> = (0..NOISE)
                .filter(|_| rng.next() % 10 < 3)
                .map(|f| (0x1000 + f * 0x10, 1))
                .collect();
            if planted_at.iter().any(|p| *p >= t && *p < t + WINDOW_MS) {
                hits.push((PLANTED, 1));
            }
            hits.sort_unstable();
            windows.push(Window {
                t,
                samples: 10,
                hits,
                leaf: Vec::new(),
            });
            t += WINDOW_MS;
        }
        Made {
            trace: Trace {
                window_ms: u32::try_from(WINDOW_MS).unwrap(),
                exe_sha256: "ab".repeat(32),
                windows,
                events,
                ..Trace::default()
            },
            transcript: NarrationTranscript {
                schema: sledgehammer_trace::narration::NARRATION_SCHEMA.into(),
                source_format: "native".into(),
                audio_start_trace_ms: 0,
                offset_ms: 0,
                segments,
            },
        }
    }

    fn sessions<'a>(made: &'a [Made], tag: &str) -> Vec<Session<'a>> {
        made.iter()
            .enumerate()
            .map(|(i, m)| Session {
                trace: &m.trace,
                trace_sha256: format!("{tag}{i}"),
                transcript: &m.transcript,
            })
            .collect()
    }

    #[test]
    fn a_planted_function_is_found_and_confirmed() {
        let plan = plan();
        let found = [session(1, 10, 650, false), session(2, 10, 650, false)];
        let list = discover(&plan, &sessions(&found, "d")).unwrap();
        assert_eq!(list.trials.min(), 20, "{:?}", list.trials);
        assert_eq!(
            list.candidates.first().map(|c| c.rva),
            Some(PLANTED),
            "{list:?}"
        );
        assert!(list.candidates.len() <= 2, "{list:?}");
        let fresh = [session(3, 6, 650, false)];
        let verdict = confirm(&plan, &list, &sessions(&fresh, "c")).unwrap();
        assert_eq!(verdict.verdict, Outcome::Confirmed, "{verdict:?}");
        assert!(verdict
            .candidates
            .iter()
            .any(|c| c.rva == PLANTED && c.confirmed));
        assert_eq!(verdict.plan_sha256, plan.sha256());
    }

    #[test]
    fn nothing_is_confirmed_when_labels_are_random() {
        let plan = plan();
        let found = [session(11, 10, 650, true), session(12, 10, 650, true)];
        let list = discover(&plan, &sessions(&found, "d")).unwrap();
        let fresh = [session(13, 6, 650, true)];
        let verdict = confirm(&plan, &list, &sessions(&fresh, "c")).unwrap();
        assert_eq!(
            verdict.verdict,
            Outcome::NotConfirmed,
            "{list:?} {verdict:?}"
        );
    }

    #[test]
    fn a_label_with_two_markers_in_reach_is_dropped() {
        let label = |t_ms| Label {
            t_ms,
            word: "map".into(),
            role: Role::Success,
        };
        let s = snap(Snap::default(), &[label(10_000)], &[8_000, 12_000]);
        assert!(s.trials.is_empty());
        assert_eq!(s.two_markers, 1);
        // Two labels reaching one marker are both dropped.
        let s = snap(Snap::default(), &[label(9_000), label(11_000)], &[10_000]);
        assert!(s.trials.is_empty());
        assert_eq!(s.shared_marker, 2);
        // One label, one marker: a trial timed by the marker.
        let s = snap(Snap::default(), &[label(11_500)], &[10_000, 20_000]);
        assert_eq!(s.trials.len(), 1);
        assert_eq!(s.trials[0].marker_ms, 10_000);
        // Out of reach.
        assert_eq!(
            snap(Snap::default(), &[label(1_000)], &[10_000]).no_marker,
            1
        );
    }

    #[test]
    fn a_result_with_a_changed_plan_is_refused() {
        let plan = plan();
        let found = [session(21, 10, 650, false), session(22, 10, 650, false)];
        let list = discover(&plan, &sessions(&found, "d")).unwrap();
        let mut changed = plan.clone();
        changed.post_ms += 100;
        let fresh = [session(23, 6, 650, false)];
        let err = confirm(&changed, &list, &sessions(&fresh, "c")).unwrap_err();
        assert!(err.contains("plan changed"), "{err}");
        // Discovery's own sessions are refused too.
        let err = confirm(&plan, &list, &sessions(&found, "d")).unwrap_err();
        assert!(err.contains("discovery"), "{err}");
    }

    #[test]
    fn the_estimated_lag_recovers_the_planted_lag() {
        let plan = plan(); // says 600 ms
        let found = [session(31, 10, 850, false), session(32, 10, 850, false)];
        let list = discover(&plan, &sessions(&found, "d")).unwrap();
        assert_eq!(
            list.candidates.first().map(|c| c.rva),
            Some(PLANTED),
            "{list:?}"
        );
        let off = list.lag_ms.abs_diff(850);
        assert!(off <= WINDOW_MS, "estimated {} ms", list.lag_ms);
    }

    #[test]
    fn the_speakers_own_reach_comes_from_calibration() {
        let trials: Vec<Trial> = [-900i64, -1100, -1000, -950, -1050, -1000]
            .iter()
            .map(|o| Trial {
                marker_ms: 10_000,
                label_ms: u64::try_from(10_000 - o).unwrap(),
                word: "map".into(),
                role: Role::Success,
            })
            .collect();
        let s = calibrate_snap(&trials).unwrap();
        assert_eq!(s.center_ms, -1000);
        assert_eq!(s.half_width_ms, 150);
        assert!(calibrate_snap(&trials[..3]).is_err());
    }

    #[test]
    fn the_vocabulary_is_closed_and_near_exact() {
        let plan = plan();
        assert_eq!(plan.role_of("Map,").map(|r| r.0), Some(Role::Success));
        assert_eq!(plan.role_of("jornal").map(|r| r.0), Some(Role::Competing));
        assert_eq!(plan.role_of("mop"), None); // short words must match exactly
        assert_eq!(plan.role_of("saddle"), None);
        let t = NarrationTranscript {
            schema: sledgehammer_trace::narration::NARRATION_SCHEMA.into(),
            source_format: "native".into(),
            audio_start_trace_ms: 0,
            offset_ms: 0,
            segments: vec![
                NarrationSegment {
                    start_ms: 1,
                    end_ms: 2,
                    text: "opening the map".into(),
                    confidence: None,
                },
                NarrationSegment {
                    start_ms: 3,
                    end_ms: 4,
                    text: "map or journal".into(),
                    confidence: None,
                },
                NarrationSegment {
                    start_ms: 5,
                    end_ms: 6,
                    text: "hello".into(),
                    confidence: None,
                },
            ],
        };
        let got = labels(&plan, &t);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].t_ms, 1);
        let bad = br#"{ "schema": "sledgehammer.trial-plan/1", "outcome": "x", "success": ["map"],
            "negative": ["map"], "competing": ["j"], "markers": {}, "lag_ms": 0, "seed": 1 }"#;
        assert!(TrialPlan::parse(bad).unwrap_err().contains("twice"));
    }
}
