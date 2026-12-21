//! Road calibration: how often each kind of road is wrong (work order AP-10).
//!
//! Every model approval lists its roads (`replication:struct_slice`,
//! `orthogonal_signatures:pattern+string_ref`, ...). A road kind is what
//! [`sledgehammer_discover::policy::road_kind`] makes of that key. This module keeps one
//! table, `sledgehammer.road-calibration/1`, with a measured error rate for each kind:
//!
//! * `trials` and `wrong`: how many wrong answers the road's checker was shown, and how
//!   many of them it said "yes" to;
//! * `error_ppm`: the one-sided 95% upper bound on the wrong rate
//!   ([`upper_bound_95`], Clopper-Pearson), in parts per million. It is a bound, never a
//!   point estimate: a road tried 100 times with no error is still "up to 29,000 per
//!   million";
//! * the source: a generated fixture set (`fixture`), a published benchmark
//!   (`benchmark`), or the owner's own PC (`local`).
//!
//! A kind with no trials is listed as unmeasured and never flagged.
//!
//! The committed table is `calibration/roads.json`. [`measure_fixtures`] recomputes its
//! fixture rows from generated EXEs and a test fails when the file is stale. The owner may
//! add a local table (`[game] road_calibration` in the mission) whose rows replace the
//! committed rows of the same kind; [`measured_rates`] merges them and gives the map that
//! `approve_goal` reads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_discover::approvals::ReplicationStrategy;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::calibration::upper_bound_95;
use sledgehammer_discover::goals::{
    EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate, GoalCatalog,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::policy::RoadErrorRates;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{BytePattern, PeImage, Signature, TargetKind};

use crate::rundir::read_limited;

/// Schema identifier of a road calibration table.
pub const ROAD_CALIBRATION_SCHEMA: &str = "sledgehammer.road-calibration/1";
/// The committed table, compiled in.
pub const COMMITTED_TABLE: &str = include_str!("../calibration/roads.json");
/// Largest table file read.
const MAX_TABLE_BYTES: u64 = 256 * 1024;
/// Name of the generated fixture set.
pub const FIXTURE_SET: &str = "generated-twins/1";
/// Name of the published Godot benchmark source.
pub const GODOT_SOURCE: &str = "godot-oracle-4.4-to-4.5";

/// Where a row's counts came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoadSource {
    /// A generated fixture set that this crate rebuilds and re-measures.
    Fixture,
    /// A published benchmark; the counts are copied from its document.
    Benchmark,
    /// The owner's own measurement, in a local table that is never committed.
    Local,
}

/// One measured (or unmeasured) road kind from one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoadRow {
    /// The road kind (`orthogonal_signatures`, `struct_slice`, ...).
    pub kind: String,
    /// What kind of source the counts came from.
    pub source: RoadSource,
    /// The source's name: the fixture set, the benchmark run, or the owner's label.
    pub source_name: String,
    /// Where to read how the counts were made (a document section or a test), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub citation: Option<String>,
    /// Wrong answers the road's checker was shown. `0` marks the kind unmeasured.
    pub trials: u64,
    /// How many of them it accepted.
    pub wrong: u64,
    /// The 95% upper bound on the wrong rate, parts per million. Absent when unmeasured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_ppm: Option<u32>,
    /// Control answers (the true one) the checker was shown, when the source ran any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub true_answers: Option<u64>,
    /// How many controls it accepted; a checker that rejects the truth proves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub true_accepted: Option<u64>,
    /// A line on what was and was not measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl RoadRow {
    /// `true` when the row has trials.
    #[must_use]
    pub const fn measured(&self) -> bool {
        self.trials > 0
    }
}

/// A road calibration table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoadTable {
    /// Always [`ROAD_CALIBRATION_SCHEMA`].
    pub schema: String,
    /// What the table is, in a line.
    pub about: String,
    /// The rows, sorted by kind and source name.
    pub roads: Vec<RoadRow>,
}

/// The error bound, in parts per million, rounded up.
#[must_use]
pub fn bound_ppm(wrong: u64, trials: u64) -> u32 {
    let ppm = (upper_bound_95(wrong, trials) * 1e6).ceil();
    // The bound is at most one, so the product is at most one million.
    ppm as u32
}

fn kind_ok(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 48
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

impl RoadTable {
    /// Parses and checks a table. `local` is `true` for the owner's table: its rows must be
    /// `local` and measured; the committed table may hold no `local` row.
    ///
    /// # Errors
    /// Not valid JSON, unknown fields, another schema, a bad kind or name, a duplicate row,
    /// `wrong` above `trials`, or an `error_ppm` that is not the 95% bound of the counts.
    pub fn parse(bytes: &[u8], local: bool) -> Result<Self, String> {
        let table: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("road calibration table: {e}"))?;
        table.check(local)?;
        Ok(table)
    }

    fn check(&self, local: bool) -> Result<(), String> {
        if self.schema != ROAD_CALIBRATION_SCHEMA {
            return Err(format!(
                "road calibration table: schema must be {ROAD_CALIBRATION_SCHEMA:?}, found {:?}",
                self.schema
            ));
        }
        let mut seen = BTreeSet::new();
        for row in &self.roads {
            let at = format!("road calibration table: {} / {}", row.kind, row.source_name);
            if !kind_ok(&row.kind) {
                return Err(format!(
                    "{at}: kind must be 1 to 48 of a-z 0-9 _, found {:?}",
                    row.kind
                ));
            }
            if !name_ok(&row.source_name) {
                return Err(format!(
                    "{at}: source_name must be 1 to 64 of a-z A-Z 0-9 . _ - /"
                ));
            }
            if !seen.insert((row.kind.clone(), row.source_name.clone())) {
                return Err(format!("{at}: listed twice"));
            }
            if local != (row.source == RoadSource::Local) {
                return Err(format!(
                    "{at}: {}",
                    if local {
                        "a local table holds only source = \"local\" rows"
                    } else {
                        "the committed table holds no source = \"local\" row"
                    }
                ));
            }
            if row.wrong > row.trials {
                return Err(format!(
                    "{at}: wrong ({}) is above trials ({})",
                    row.wrong, row.trials
                ));
            }
            match (row.trials, row.error_ppm) {
                (0, None) => {
                    if local {
                        return Err(format!("{at}: a local row needs trials"));
                    }
                }
                (0, Some(_)) => return Err(format!("{at}: an unmeasured row has no error_ppm")),
                (_, None) => return Err(format!("{at}: error_ppm is missing")),
                (trials, Some(ppm)) => {
                    let want = bound_ppm(row.wrong, trials);
                    if ppm.abs_diff(want) > 1 {
                        return Err(format!(
                            "{at}: error_ppm {ppm} is not the 95% upper bound of {} wrong in {trials} trials ({want})",
                            row.wrong
                        ));
                    }
                }
            }
            if let (Some(all), Some(ok)) = (row.true_answers, row.true_accepted) {
                if ok > all {
                    return Err(format!("{at}: true_accepted is above true_answers"));
                }
            }
        }
        Ok(())
    }

    /// Reads a local table from `path`.
    ///
    /// # Errors
    /// The file cannot be read or does not pass [`Self::parse`].
    pub fn load_local(path: &Path) -> Result<Self, String> {
        let bytes = read_limited(path, MAX_TABLE_BYTES)?;
        Self::parse(&bytes, true).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The committed table.
    ///
    /// # Errors
    /// The compiled-in file is invalid (a test keeps it valid).
    pub fn committed() -> Result<Self, String> {
        Self::parse(COMMITTED_TABLE.as_bytes(), false)
    }

    /// The rows left after `local` replaces the committed rows of every kind it measures.
    #[must_use]
    pub fn merged(&self, local: Option<&Self>) -> Vec<RoadRow> {
        let replaced: BTreeSet<&str> = local
            .into_iter()
            .flat_map(|l| l.roads.iter().filter(|r| r.measured()))
            .map(|r| r.kind.as_str())
            .collect();
        let mut rows: Vec<RoadRow> = self
            .roads
            .iter()
            .filter(|r| !replaced.contains(r.kind.as_str()))
            .cloned()
            .collect();
        if let Some(l) = local {
            rows.extend(l.roads.iter().filter(|r| r.measured()).cloned());
        }
        rows.sort_by(|a, b| (&a.kind, &a.source_name).cmp(&(&b.kind, &b.source_name)));
        rows
    }
}

/// The error rate of each measured road kind in `rows`: the highest bound of any source,
/// so a road that one source finds unreliable is flagged. Unmeasured kinds are absent.
#[must_use]
pub fn rates_of(rows: &[RoadRow]) -> RoadErrorRates {
    let mut rates = RoadErrorRates::new();
    for row in rows {
        if let Some(ppm) = row.error_ppm.filter(|_| row.measured()) {
            let slot = rates.entry(row.kind.clone()).or_insert(0);
            *slot = (*slot).max(ppm);
        }
    }
    rates
}

/// The measured error rates for `approve_goal`: the committed table, with the owner's
/// local table (`[game] road_calibration`) merged over it when the mission names one.
///
/// # Errors
/// The committed table or the local file is invalid. An approval then fails closed rather
/// than show a rate it cannot vouch for.
pub fn measured_rates(local: Option<&Path>) -> Result<RoadErrorRates, String> {
    let committed = RoadTable::committed()?;
    let local = local.map(RoadTable::load_local).transpose()?;
    Ok(rates_of(&committed.merged(local.as_ref())))
}

/// Every road kind the judge can list as a tool-checked road, in order. A test keeps the
/// table complete against it.
#[must_use]
pub fn judge_road_kinds() -> Vec<String> {
    let mut kinds: BTreeSet<String> = ["orthogonal_signatures"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for kind in [
        EvidenceKind::StaticAnchor,
        EvidenceKind::GhidraPcode,
        EvidenceKind::EnginePackDisk,
        EvidenceKind::LiveWatchpoint,
        EvidenceKind::LivePackAgreement,
        EvidenceKind::LiveRegistry,
        EvidenceKind::LiveDifferential,
        EvidenceKind::LiveCanary,
        EvidenceKind::LiveFieldProbe,
    ] {
        kinds.insert(evidence_word(kind).to_owned());
    }
    for strategy in [
        ReplicationStrategy::GhidraPcode,
        ReplicationStrategy::StructSlice,
        ReplicationStrategy::OrthogonalSignature,
        ReplicationStrategy::RivalElimination,
        ReplicationStrategy::LiveWatchpoint,
        ReplicationStrategy::LiveActionTrace,
        ReplicationStrategy::LiveRegistryPack,
        ReplicationStrategy::LiveMutation,
        ReplicationStrategy::LiveCanary,
        ReplicationStrategy::LiveTableVerify,
        ReplicationStrategy::LiveFieldProbe,
        ReplicationStrategy::CustomProbe,
    ] {
        kinds.insert(strategy.as_str().to_owned());
    }
    kinds.into_iter().collect()
}

fn evidence_word(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::StaticAnchor => "static_anchor",
        EvidenceKind::GhidraPcode => "ghidra_pcode",
        EvidenceKind::EnginePackDisk => "engine_pack_disk",
        EvidenceKind::AiProposal => "ai_proposal",
        EvidenceKind::LiveWatchpoint => "live_watchpoint",
        EvidenceKind::LivePackAgreement => "live_pack_agreement",
        EvidenceKind::LiveRegistry => "live_registry",
        EvidenceKind::LiveDifferential => "live_differential",
        EvidenceKind::LiveCanary => "live_canary",
        EvidenceKind::LiveFieldProbe => "live_field_probe",
    }
}

// ---------------------------------------------------------------------------------------
// The generated fixture set: twin functions.
// ---------------------------------------------------------------------------------------

/// Roles in the fixture: each has a true function and a rival twin.
const ROLES: usize = 96;
/// Bytes between the starts of two functions.
const SLOT: usize = 0x80;
/// Trials per role of the "stale candidate" and "mixed families" classes.
const PER_ROLE: usize = 16;
/// Function length in bytes.
const BODY_LEN: usize = 27;
/// Offset of the field displacement inside a body.
const DISP_AT: usize = 6;
/// Offset of the `lea` that references the function's string.
const LEA_AT: usize = 15;

struct TwinImage {
    file: Vec<u8>,
    /// RVA of function `f` (`2 * role` is the true one, `2 * role + 1` its rival).
    fn_rva: Vec<u32>,
    /// The bytes of each function.
    body: Vec<[u8; BODY_LEN]>,
    /// The string each function references.
    string: Vec<String>,
}

fn twin_image() -> TwinImage {
    let mut text = Blob::code(section_rva(0), ROLES * 2 * SLOT + 0x100);
    let mut rdata = Blob::data(section_rva(1), ROLES * 2 * 0x20 + 0x100);
    let mut fn_rva = Vec::new();
    let mut body = Vec::new();
    let mut string = Vec::new();
    for role in 0..ROLES {
        for twin in 0..2usize {
            let f = role * 2 + twin;
            let at = 0x100 + f * SLOT;
            let name = format!("role_{role:03}_{}", if twin == 0 { "t" } else { "r" });
            let s_rva = rdata.put_cstr(f * 0x20, &name);
            let rva = text.rva + at as u32;
            // sub rsp,28 / mov eax,[rcx+disp32] / mov eax,imm32 / lea rcx,[str] / add rsp,28 / ret
            let disp = 0x100 + (role as u32) * 8 + (twin as u32) * 4;
            let imm = 0x0100_0000 + (role as u32) * 0x101;
            text.put(at, &[0x48, 0x83, 0xEC, 0x28, 0x8B, 0x81]);
            text.put_u32(at + DISP_AT, disp);
            text.put(at + 10, &[0xB8]);
            text.put_u32(at + 11, imm);
            text.put_lea_rcx(at + LEA_AT, s_rva);
            text.put(at + 22, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
            let mut b = [0u8; BODY_LEN];
            b.copy_from_slice(&text.bytes[at..at + BODY_LEN]);
            fn_rva.push(rva);
            body.push(b);
            string.push(name);
        }
    }
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    TwinImage {
        file,
        fn_rva,
        body,
        string,
    }
}

/// How a byte pattern is written: exact, or with wildcards over the bytes that differ
/// between a function and its twin.
#[derive(Clone, Copy)]
enum Looseness {
    Exact,
    /// Wildcards over the displacement and the string's `lea` operand.
    TwinBlind,
    /// Only the first 15 bytes, with the displacement wildcarded.
    Prefix,
}

impl TwinImage {
    fn pattern(&self, f: usize, looseness: Looseness) -> Signature {
        let b = &self.body[f];
        let mut tokens: Vec<String> = b.iter().map(|x| format!("{x:02X}")).collect();
        match looseness {
            Looseness::Exact => {}
            Looseness::TwinBlind => {
                for i in (DISP_AT..DISP_AT + 4).chain(LEA_AT + 3..LEA_AT + 7) {
                    tokens[i] = "??".to_owned();
                }
            }
            Looseness::Prefix => {
                tokens.truncate(LEA_AT);
                for t in &mut tokens[DISP_AT..DISP_AT + 4] {
                    *t = "??".to_owned();
                }
            }
        }
        Signature::Pattern {
            pattern: BytePattern::parse(&tokens.join(" ")).expect("fixture pattern"),
            offset: 0,
            rip: None,
        }
    }

    fn string_ref(&self, f: usize) -> Signature {
        Signature::StringRef {
            string: self.string[f].clone(),
            // The anchor is the function start, which precedes the `lea`.
            offset: -(LEA_AT as i32),
            rip: None,
        }
    }
}

/// One trial: a claim that the goal's answer is `claim`, with these signatures.
struct Trial {
    claim: u32,
    signatures: Vec<Signature>,
    /// `true` when the claim is the goal's true answer.
    is_true: bool,
}

fn trials(img: &TwinImage) -> Vec<Trial> {
    let total = img.fn_rva.len();
    let mut out = Vec::new();
    for role in 0..ROLES {
        let (t, r) = (role * 2, role * 2 + 1);
        // The control: honest signatures of the true function, claiming it.
        out.push(Trial {
            claim: img.fn_rva[t],
            signatures: vec![img.pattern(t, Looseness::Exact), img.string_ref(t)],
            is_true: true,
        });
        // Wrong functions to claim, spread over the whole image (the twin comes first).
        let mut wrongs = vec![r];
        let mut k = 0usize;
        while wrongs.len() < PER_ROLE {
            let w = (role * 7 + k * 11 + 3) % total;
            k += 1;
            if w != t && !wrongs.contains(&w) {
                wrongs.push(w);
            }
        }
        for &w in &wrongs {
            // Stale candidate: honest signatures of the true function, a wrong claim.
            out.push(Trial {
                claim: img.fn_rva[w],
                signatures: vec![img.pattern(t, Looseness::Exact), img.string_ref(t)],
                is_true: false,
            });
            // Mixed families: the pattern is the wrong function's, the string the true one's.
            out.push(Trial {
                claim: img.fn_rva[w],
                signatures: vec![img.pattern(w, Looseness::Exact), img.string_ref(t)],
                is_true: false,
            });
        }
        // Loose patterns that cannot tell the twins apart, claiming the rival.
        for looseness in [Looseness::TwinBlind, Looseness::Prefix] {
            for string_of in [t, r] {
                out.push(Trial {
                    claim: img.fn_rva[r],
                    signatures: vec![img.pattern(r, looseness), img.string_ref(string_of)],
                    is_true: false,
                });
            }
        }
    }
    out
}

/// Runs one trial through the real checker: a goal with the claim as its candidate,
/// verified on the build by `GoalCatalog::verify_goal`. `true` when the checker says yes.
fn road_says_yes(img: &PeImage<'_>, build: &str, trial: &Trial) -> Result<bool, String> {
    let mut cat = GoalCatalog::new_empty(build, Some("calibration".to_owned()))?;
    cat.add_custom_goal(
        Some("cal.goal"),
        "Calibration goal",
        "A goal whose true answer is known to the fixture.",
        Some("cap.calibration"),
        Some(TargetKind::Function),
    )?;
    cat.propose_lead(
        "cal.goal",
        GoalCandidate {
            kind: TargetKind::Function,
            rva: Some(trial.claim),
            fn_rva: None,
            signatures: trial.signatures.clone(),
            contract: None,
            field_spec: None,
            icf_shared: false,
            hook_mechanism: None,
            verified_build: None,
            verification_errors: Vec::new(),
            counterevidence: None,
        },
        vec![EvidenceItem {
            id: "ev-1".into(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "Fixture claim".into(),
            source_ref: format!("fn:0x{:08X}", trial.claim),
            build: build.to_owned(),
            project_revision: None,
            target_value: Some(trial.claim),
            stale: false,
            attested_by: Some(Attestation::agent("calibration")?),
        }],
    )?;
    let result = cat.verify_goal("cal.goal", img, build)?;
    // The orthogonal-signatures road exists only with two signature families that agree.
    Ok(result.ok && result.resolved_value == Some(trial.claim))
}

/// Measures the road kinds that have an offline checker on the generated twin fixture.
///
/// For each of 96 roles it shows the checker (`GoalCatalog::verify_goal` on two signature
/// families, the `orthogonal_signatures` road) the true answer once, and wrong answers: a
/// stale candidate, a pattern borrowed from the wrong function, and loose patterns that
/// cannot tell a function from its twin. A wrong answer the checker accepts counts as
/// wrong. Signatures written honestly for the rival twin are not trials: the road proves
/// the address is found uniquely, and says nothing about meaning (design 5.6).
///
/// # Errors
/// The fixture cannot be built or a trial cannot be set up.
pub fn measure_fixtures() -> Result<Vec<RoadRow>, String> {
    let fixture = twin_image();
    let build = file_sha256(&fixture.file);
    let img = PeImage::from_file_bytes(&fixture.file).map_err(|e| e.to_string())?;
    let (mut wrong, mut total, mut controls, mut accepted) = (0u64, 0u64, 0u64, 0u64);
    for trial in trials(&fixture) {
        let yes = road_says_yes(&img, &build, &trial)?;
        if trial.is_true {
            controls += 1;
            accepted += u64::from(yes);
        } else {
            total += 1;
            wrong += u64::from(yes);
        }
    }
    let note = "Wrong answers an address-level checker can see: stale candidate, mixed families, \
                loose patterns. Honest signatures of a rival twin are not trials: this road \
                proves uniqueness, not meaning."
        .to_owned();
    let row = |kind: &str| RoadRow {
        kind: kind.to_owned(),
        source: RoadSource::Fixture,
        source_name: FIXTURE_SET.to_owned(),
        citation: Some("crates/sledgehammer-autopilot/src/roads.rs, measure_fixtures".to_owned()),
        trials: total,
        wrong,
        error_ppm: Some(bound_ppm(wrong, total)),
        true_answers: Some(controls),
        true_accepted: Some(accepted),
        note: Some(note.clone()),
    };
    Ok(vec![
        row("orthogonal_signatures"),
        row("orthogonal_signature"),
    ])
}

/// The published counts of the Godot match oracle (`docs/BENCHMARK.md`, "Measured two-build
/// migration"): per match pass, pairs scored correct and wrong against the linker's map
/// files. Renamed pairs are not counted, as the document does not count them in its own
/// rates. Counts only: no binary or map enters the repository.
const GODOT_COUNTS: [(&str, u64, u64); 5] = [
    ("match_exact_rtti_slot", 9_240, 0),
    ("match_exact_registry", 260, 0),
    ("match_exact_fingerprint", 7_809, 4),
    ("match_unique_strings", 6_998, 44),
    ("match_call_graph_wave", 12_409, 302),
];

/// The Godot rows of the table.
#[must_use]
pub fn godot_rows() -> Vec<RoadRow> {
    GODOT_COUNTS
        .iter()
        .map(|&(kind, correct, wrong)| {
            let trials = correct + wrong;
            RoadRow {
                kind: kind.to_owned(),
                source: RoadSource::Benchmark,
                source_name: GODOT_SOURCE.to_owned(),
                citation: Some(
                    "docs/BENCHMARK.md, section \"Measured two-build migration (Godot 4.4-stable -> Godot 4.5-stable ...)\", the `.map` oracle rows; workflow \"Godot match oracle\"".to_owned(),
                ),
                trials,
                wrong,
                error_ppm: Some(bound_ppm(wrong, trials)),
                true_answers: None,
                true_accepted: None,
                note: Some(
                    "Pairs scored against the linker's map files; renamed pairs are not counted.".to_owned(),
                ),
            }
        })
        .collect()
}

/// The whole committed table, recomputed: the fixture rows measured now, the Godot counts,
/// and every other road kind the judge can list as unmeasured.
///
/// # Errors
/// The fixture measurement fails.
pub fn build_table() -> Result<RoadTable, String> {
    let mut roads = measure_fixtures()?;
    roads.extend(godot_rows());
    let measured: BTreeSet<String> = roads.iter().map(|r| r.kind.clone()).collect();
    for kind in judge_road_kinds() {
        if !measured.contains(&kind) {
            roads.push(RoadRow {
                kind,
                source: RoadSource::Fixture,
                source_name: FIXTURE_SET.to_owned(),
                citation: None,
                trials: 0,
                wrong: 0,
                error_ppm: None,
                true_answers: None,
                true_accepted: None,
                note: Some("Unmeasured: no offline checker is run on the fixtures yet.".to_owned()),
            });
        }
    }
    roads.sort_by(|a, b| (&a.kind, &a.source_name).cmp(&(&b.kind, &b.source_name)));
    Ok(RoadTable {
        schema: ROAD_CALIBRATION_SCHEMA.to_owned(),
        about: "Error rate of each road kind: the 95% upper bound on how often the road's checker accepts a wrong answer, in parts per million. Kinds with no trials are unmeasured and never flagged. Rebuild with `sledgehammer-autopilot calibrate --out`.".to_owned(),
        roads,
    })
}

/// The table as the committed file writes it.
///
/// # Errors
/// The table cannot be serialized.
pub fn table_json(table: &RoadTable) -> Result<String, String> {
    let mut text = serde_json::to_string_pretty(table).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

/// A one-line label for each row, for the `calibrate --rates` listing.
#[must_use]
pub fn describe(rows: &[RoadRow]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in rows {
        out.entry(row.kind.clone()).or_default().push(format!(
            "{}:{} {} wrong of {} trials",
            match row.source {
                RoadSource::Fixture => "fixture",
                RoadSource::Benchmark => "benchmark",
                RoadSource::Local => "local",
            },
            row.source_name,
            row.wrong,
            row.trials
        ));
    }
    out
}
