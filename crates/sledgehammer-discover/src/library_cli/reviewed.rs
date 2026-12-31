//! Cross-check a private review against the original play reports. The review
//! proposes a link, never an address, a signature or an approval.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sledgehammer_discover::library::numbers::{changed, Numbers, Spot};
use sledgehammer_discover::library::{Answers, ValueAnswer, Wanted};
use sledgehammer_discover::play::learn::{Learned, LEARNED_SCHEMA};

use super::{file_sha256, read_json, Request, Work};

#[derive(Deserialize)]
struct Ledger {
    schema: String,
    build: String,
    wanted_sha256: String,
    observations_sha256: String,
    sources: Vec<Launch>,
    decisions: Vec<Decision>,
    rejections: Vec<Rejection>,
}

#[derive(Deserialize)]
struct Rejection {
    reason: String,
}

#[derive(Deserialize)]
struct Launch {
    start: u64,
    from_ms: u32,
    until_ms: u32,
    build: Option<String>,
    screens_only: bool,
    session_sha256: String,
    frame_digest: String,
    learned_sha256: Option<String>,
    earlier: Option<String>,
    labels: Vec<Label>,
}

#[derive(Deserialize)]
struct Label {
    label: String,
    role: Option<String>,
    status: String,
    controls: BTreeMap<String, [Point; 2]>,
}

#[derive(Deserialize)]
struct Point {
    id: String,
    control: String,
    t_ms: u32,
    value: String,
    other: String,
}

#[derive(Deserialize)]
struct Observation {
    id: String,
    start: u64,
    t_ms: u32,
    label: String,
    value: Option<String>,
    outcome: String,
}

#[derive(Deserialize)]
struct Decision {
    role: String,
    label: String,
    eligible: bool,
    reason: String,
    starts: Vec<u64>,
}

fn evidence(path: &Path, ledger: &Ledger) -> Result<BTreeMap<String, Observation>, String> {
    let ids: BTreeSet<&str> = ledger
        .sources
        .iter()
        .flat_map(|s| &s.labels)
        .flat_map(|l| l.controls.values())
        .flatten()
        .flat_map(|p| [p.id.as_str(), p.control.as_str()])
        .collect();
    let mut rows = BTreeMap::new();
    let mut hash = Sha256::new();
    let file = std::fs::File::open(path.with_file_name("observations.jsonl"))
        .map_err(|e| e.to_string())?;
    let mut input = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        if input
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            break;
        }
        hash.update(&line);
        let row: Observation = serde_json::from_slice(&line).map_err(|e| e.to_string())?;
        if ids.contains(row.id.as_str()) && rows.insert(row.id.clone(), row).is_some() {
            return Err("duplicate control observation".into());
        }
    }
    let mut observed = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(observed, "{byte:02x}").expect("writing a string");
    }
    if rows.len() != ids.len() || observed != ledger.observations_sha256 {
        return Err("incomplete or stale review observations".into());
    }
    Ok(rows)
}

fn controlled(
    source: &Launch,
    label: &Label,
    rival: &str,
    rows: &BTreeMap<String, Observation>,
    shown: &[String],
) -> bool {
    let Some((scene, _)) = label.label.split_once('.') else {
        return false;
    };
    let other = format!("{scene}.{rival}");
    ["rival", "target"].into_iter().all(|key| {
        let Some([a, b]) = label.controls.get(key) else {
            return false;
        };
        let valid = |point: &Point| {
            let matches = |id: &str, name: &str, value: &str| {
                rows.get(id).is_some_and(|row| {
                    row.start == source.start
                        && row.t_ms == point.t_ms
                        && row.label == name
                        && row.value.as_deref() == Some(value)
                        && (row.outcome == "read"
                            || (row.outcome == "control_only"
                                && name == other
                                && matches!(rival, "npc_hp" | "npc_health" | "npc_vitality")))
                })
            };
            (source.from_ms..=source.until_ms).contains(&point.t_ms)
                && shown.contains(&point.value)
                && matches(&point.id, &label.label, &point.value)
                && matches(&point.control, &other, &point.other)
        };
        valid(a)
            && valid(b)
            && a.t_ms < b.t_ms
            && if key == "target" {
                a.other == b.other && changed(&[a.value.clone(), b.value.clone()])
            } else {
                a.value == b.value && changed(&[a.other.clone(), b.other.clone()])
            }
    })
}

#[cfg(test)]
#[test]
fn npc_readings_can_only_support_the_control_side_of_a_health_comparison() {
    let source: Launch = serde_json::from_value(serde_json::json!({
        "start":1, "from_ms":0, "until_ms":30, "screens_only":false,
        "session_sha256":"session", "frame_digest":"frames", "labels":[]
    }))
    .unwrap();
    let mut rows = BTreeMap::new();
    let mut points = Vec::new();
    for (t, hp, npc) in [(0, "9", "4"), (10, "9", "5"), (20, "8", "5")] {
        for (name, value, outcome) in [("player_hp", hp, "read"), ("npc_hp", npc, "control_only")] {
            let id = format!("{name}-{t}");
            rows.insert(
                id.clone(),
                Observation {
                    id,
                    start: 1,
                    t_ms: t,
                    label: format!("hud.{name}"),
                    value: Some(value.into()),
                    outcome: outcome.into(),
                },
            );
        }
        points.push(serde_json::json!({
            "id":format!("player_hp-{t}"), "control":format!("npc_hp-{t}"),
            "t_ms":t, "value":hp, "other":npc
        }));
    }
    let label: Label = serde_json::from_value(serde_json::json!({
        "label":"hud.player_hp", "status":"mapped",
        "controls":{"rival":[points[0], points[1]], "target":[points[1], points[2]]}
    }))
    .unwrap();
    let check = |rows: &BTreeMap<String, Observation>| {
        controlled(&source, &label, "npc_hp", rows, &["9".into(), "8".into()])
    };
    assert!(check(&rows));
    rows.get_mut("player_hp-0").unwrap().outcome = "control_only".into();
    assert!(!check(&rows));
    rows.get_mut("player_hp-0").unwrap().outcome = "read".into();
    rows.get_mut("npc_hp-10").unwrap().outcome = "ocr_disagreement".into();
    assert!(!check(&rows));
}

fn role_control(wanted: &Wanted, decision: &Decision) -> Result<&'static str, String> {
    let goal = wanted
        .values
        .get(&decision.role)
        .ok_or("unrequested value")?;
    let (_, name) = decision
        .label
        .split_once('.')
        .ok_or("missing label context")?;
    let word = name.strip_prefix("player_").ok_or("no explicit player")?;
    if goal.of != "player"
        || !wanted.things[&goal.of].one
        || !goal.words.iter().any(|w| w == word)
        || goal.not.iter().any(|w| w == word)
    {
        return Err("no unique matching owner or label".into());
    }
    match word {
        "gold" | "coins" | "cash" | "money" | "currency" => Ok("price"),
        "hp" => Ok("npc_hp"),
        "health" => Ok("npc_health"),
        "vitality" => Ok("npc_vitality"),
        _ => Err("no controlled interpretation for this role".into()),
    }
}

pub(super) fn same(a: &Spot, b: &Spot) -> bool {
    (
        a.global,
        a.kind,
        a.offset,
        &a.steps,
        a.value,
        a.divide,
        a.minutes_behind,
    ) == (
        b.global,
        b.kind,
        b.offset,
        &b.steps,
        b.value,
        b.divide,
        b.minutes_behind,
    )
}

fn verify(
    decision: &Decision,
    rival: &str,
    rows: &BTreeMap<String, Observation>,
    trials: &BTreeMap<u64, (&Launch, Learned)>,
) -> Result<Numbers, String> {
    if decision.reason != "reviewable"
        || decision.starts.len() < 3
        || decision.starts.iter().ne(trials.keys())
    {
        return Err("a draft needs discovery, restart and holdout with no omitted launches".into());
    }
    let mut frozen: Option<&Vec<Spot>> = None;
    let mut previous = BTreeSet::new();
    let mut result: Option<Numbers> = None;
    for (source, learned) in trials.values() {
        let mut labels = source
            .labels
            .iter()
            .filter(|l| l.role.as_ref() == Some(&decision.role));
        let label = labels.next().ok_or("missing owner evidence")?;
        let value = learned
            .values
            .get(&decision.label)
            .ok_or("missing original value")?;
        if labels.next().is_some()
            || label.label != decision.label
            || label.status != "mapped"
            || !controlled(source, label, rival, rows, &value.shown)
            || !value.wrong.is_empty()
            || value.passed > 0
            || !value.look_at.is_empty()
            || !changed(&value.shown)
            || value.fits_again
        {
            return Err("ambiguous, approximate or uncontrolled observation".into());
        }
        let Some(initial) = frozen else {
            if value.held || source.earlier.is_some() || value.spots.is_empty() {
                return Err("missing original discovery".into());
            }
            frozen = Some(&value.spots);
            previous.insert(source.learned_sha256.as_deref().unwrap());
            continue;
        };
        let numbers = value.numbers();
        let candidate = numbers
            .sure()
            .ok_or("the original report has no unique field")?;
        if candidate.global.is_none()
            || candidate.kind.is_some()
            || candidate.divide == 0
            || (candidate.steps.is_none() && candidate.offset != 0)
            || !value.held
            || !source
                .earlier
                .as_deref()
                .is_some_and(|s| previous.contains(s))
            || !initial.iter().any(|p| p.moved && same(p, candidate))
            || result
                .as_ref()
                .is_some_and(|n| !same(&n.places[0], candidate))
        {
            return Err("field changed or did not hold after a restart".into());
        }
        previous.insert(source.learned_sha256.as_deref().unwrap());
        result = Some(numbers);
    }
    result.ok_or_else(|| "missing holdout".into())
}

pub(super) fn apply(
    path: &Path,
    request: &Request,
    work: &mut Work,
    wanted: &Wanted,
    answers: &mut Answers,
) -> Result<usize, String> {
    let ledger: Ledger = read_json(path)?;
    if ledger.schema != "sledgehammer.review-ledger/1"
        || ledger.build != work.state.build
        || ledger.wanted_sha256
            != file_sha256(&std::fs::read(&request.want).map_err(|e| e.to_string())?)
        || ledger
            .rejections
            .iter()
            .any(|r| r.reason != "duplicate_launch")
    {
        return Err("wrong build, manifest, or incomplete review".into());
    }
    if !work.state.on_screen.is_empty()
        || !work.state.numbers.is_empty()
        || work.file("answers.json").exists()
    {
        return Err("use a separate --work for offline drafts".into());
    }
    let rows = evidence(path, &ledger)?;
    let mut reports = BTreeMap::new();
    for path in &request.played {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let learned: Learned = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if learned.schema != LEARNED_SCHEMA || learned.build != ledger.build || learned.start == 0 {
            return Err("invalid play report or different build".into());
        }
        reports.insert(file_sha256(&bytes), learned);
    }
    let mut trials = BTreeMap::new();
    let mut images = BTreeSet::new();
    let mut sessions = BTreeSet::new();
    for source in &ledger.sources {
        if source.screens_only {
            if source.learned_sha256.is_some() {
                return Err("screens alone cannot support memory claims".into());
            }
            continue;
        }
        let hash = source
            .learned_sha256
            .as_deref()
            .ok_or("missing play identity")?;
        let report = reports
            .remove(hash)
            .ok_or("missing, duplicate or stale --played input")?;
        if source.build.as_ref() != Some(&ledger.build)
            || report.start != source.start
            || !sessions.insert(&source.session_sha256)
            || !images.insert(&source.frame_digest)
            || trials.insert(source.start, (source, report)).is_some()
        {
            return Err("inconsistent or repeated launch".into());
        }
    }
    if !reports.is_empty() || trials.is_empty() {
        return Err("supply all and only the play reports for the review".into());
    }
    for decision in ledger.decisions.iter().filter(|d| d.eligible) {
        let rival = role_control(wanted, decision)?;
        let numbers = verify(decision, rival, &rows, &trials)?;
        let spot = &numbers.places[0];
        let global = spot.global.ok_or("no route")?;
        let answer = ValueAnswer {
            global: Some(format!("0x{global:X}")),
            steps: spot.steps.clone(),
            offset: spot.steps.as_ref().map(|_| spot.offset),
            divide: Some(spot.divide),
            value: Some(spot.value),
            minutes_behind: spot.minutes_behind,
            why: format!(
                "Private draft. Controlled observations on {} starts, including a holdout.",
                trials.len()
            ),
            ..ValueAnswer::default()
        };
        if answers
            .values
            .insert(decision.role.clone(), answer)
            .is_some()
        {
            return Err("duplicate draft role".into());
        }
        work.state.numbers.insert(decision.role.clone(), numbers);
    }
    Ok(answers.values.len())
}
