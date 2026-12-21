//! What every end-to-end run must show, whatever the model did: labels stay truthful, the
//! journal and the project's files stay readable, and the report lists the approvals that
//! rest on no tool-checked semantic road first.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sledgehammer_autopilot::journal::{self, Entry, Status, TOOL_CALL_STEP};
use sledgehammer_autopilot::recipe::{
    CANARY_CHECK_LINE, EXPLORE_UI_LINE, FIELD_PROBE_LINE, MUTATION_CHECK_LINE, RECIPE_LINE,
    RECIPE_STEP_LINE, TABLE_VERIFY_LINE, VERIFY_HOOK_LINE,
};
use sledgehammer_autopilot::report::{self, Report};
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_discover::approvals::{
    load_approval_queue, read_replications, APPROVALS_DIR, DECISIONS_FILE, REPLICATIONS_FILE,
    REQUESTS_FILE,
};
use sledgehammer_discover::attest::{tool_names, Attestation, AttestationForm};
use sledgehammer_discover::goals::{load_from_project, GoalCatalog};
use sledgehammer_discover::model_approval::model_approval_states;

/// The trust ledger, relative to the project (the mission names no other).
pub const TRUST_LEDGER: &str = "autopilot/trust.jsonl";
/// The flag of an approval no tool-checked semantic road supports.
pub const FLAG_NO_SEMANTIC: &str = "no_tool_checked_semantic_road";

/// The record files of a project, relative to it.
#[must_use]
pub fn record_files() -> [PathBuf; 4] {
    [
        Path::new(APPROVALS_DIR).join(REPLICATIONS_FILE),
        Path::new(APPROVALS_DIR).join(REQUESTS_FILE),
        Path::new(APPROVALS_DIR).join(DECISIONS_FILE),
        PathBuf::from(TRUST_LEDGER),
    ]
}

/// The lines of a JSON-lines file (none when it does not exist). Every line must parse.
#[must_use]
pub fn jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| {
            serde_json::from_str(l)
                .unwrap_or_else(|e| panic!("{}: a line is not JSON ({e}): {l}", path.display()))
        })
        .collect()
}

/// What the project held before a run: `goals.json`, every evidence item, and how many
/// lines each record file had.
pub struct Snapshot {
    /// `goals.json`, byte for byte.
    pub goals: Vec<u8>,
    evidence: BTreeSet<(String, String)>,
    lines: BTreeMap<PathBuf, usize>,
}

impl Snapshot {
    /// Takes the snapshot.
    #[must_use]
    pub fn take(project: &Path) -> Self {
        let catalog = load_from_project(project).unwrap().unwrap();
        let evidence = catalog
            .goals
            .iter()
            .flat_map(|g| {
                g.evidence
                    .iter()
                    .map(|e| (g.id.clone(), serde_json::to_string(e).unwrap()))
            })
            .collect();
        let lines = record_files()
            .into_iter()
            .map(|f| {
                let n = jsonl(&project.join(&f)).len();
                (f, n)
            })
            .collect();
        Self {
            goals: fs::read(project.join("goals.json")).unwrap(),
            evidence,
            lines,
        }
    }

    /// What the project held when lead session `n` of the run started (after the first
    /// pass), as the fake model recorded it; `None` when the session left no record.
    #[must_use]
    pub fn at_session_start(run_dir: &Path, n: usize) -> Option<Self> {
        let records = crate::fake_model::records(run_dir);
        let goals = fs::read(records.join(format!("{n}.goals.json"))).ok()?;
        let counts: BTreeMap<String, usize> =
            serde_json::from_slice(&fs::read(records.join(format!("{n}.lines.json"))).ok()?)
                .unwrap();
        let catalog: GoalCatalog = serde_json::from_slice(&goals).unwrap();
        let evidence = catalog
            .goals
            .iter()
            .flat_map(|g| {
                g.evidence
                    .iter()
                    .map(|e| (g.id.clone(), serde_json::to_string(e).unwrap()))
            })
            .collect();
        let lines = counts
            .into_iter()
            .map(|(f, n)| (PathBuf::from(f), n))
            .collect();
        Some(Self {
            goals,
            evidence,
            lines,
        })
    }

    /// The lines `file` gained since the snapshot.
    #[must_use]
    pub fn new_lines(&self, project: &Path, file: &Path) -> Vec<Value> {
        let skip = self.lines.get(file).copied().unwrap_or(0);
        jsonl(&project.join(file)).into_iter().skip(skip).collect()
    }
}

/// The `tool:` names a tool call's own code, or a step of the deterministic first pass
/// (named `first_pass:<step>`), may write on a record.
fn writers(tool: &str) -> &'static [&'static str] {
    match tool {
        "propose_candidate" => &[tool_names::CONFLICT_CHECK],
        "run_replication" => &[
            tool_names::REPLICATE_STRUCT_SLICE,
            tool_names::REPLICATE_SIGNATURES,
            tool_names::REPLICATE_RIVALS,
            tool_names::DECOMPILE,
        ],
        "decompile_target" => &[tool_names::DECOMPILE],
        "live_promote_watchpoint" => &[tool_names::MCP_WATCH_PROMOTE],
        // The recipe runner's own records: a confirmation in a fresh game process,
        // the mutation check, and the passive execution canary check.
        "run_recipe" => &[
            tool_names::MCP_LIVE_RECIPE_CONFIRM,
            tool_names::MCP_LIVE_MUTATION,
            tool_names::MCP_LIVE_CANARY,
            tool_names::MCP_LIVE_TABLE_VERIFY,
            tool_names::MCP_LIVE_FIELD_PROBE,
            tool_names::MCP_LIVE_HOOK_PROBE,
        ],
        "trace_rank" => &[tool_names::TRACE_RANK],
        "trace_confirm" => &[tool_names::TRACE_CONFIRM_BOUND],
        "first_pass:auto_sig" => &[tool_names::AUTO_SIG],
        "first_pass:verify" => &[tool_names::VERIFY],
        "first_pass:decompile" => &[tool_names::DECOMPILE],
        "first_pass:replicate_struct_slice" => &[tool_names::REPLICATE_STRUCT_SLICE],
        "first_pass:replicate_signatures" => &[tool_names::REPLICATE_SIGNATURES],
        "first_pass:replicate_rivals" => &[tool_names::REPLICATE_RIVALS],
        _ => &[],
    }
}

/// The run journal.
#[must_use]
pub fn journal_entries(run_dir: &Path) -> Vec<Entry> {
    journal::read(&run_dir.join("journal.jsonl"))
        .unwrap()
        .entries
}

/// The tool calls whose code ran in the run, as `(tool, goal)`: every call journaled as
/// started whose ending (the next line with its key) is not `refused`. A call cut short,
/// with no ending, may have run. The first pass's steps on a goal count as calls named
/// `first_pass:<step>`. A live recipe's lines count too: the recipe and its mutation check
/// as `run_recipe` on the recipe's goal, each call it makes as that tool on that goal.
fn calls_that_ran(entries: &[Entry]) -> BTreeSet<(String, Option<String>)> {
    let mut out = BTreeSet::new();
    for (i, e) in entries.iter().enumerate() {
        if e.status != Status::Started {
            continue;
        }
        let recipe_line = [
            RECIPE_LINE,
            RECIPE_STEP_LINE,
            MUTATION_CHECK_LINE,
            CANARY_CHECK_LINE,
            TABLE_VERIFY_LINE,
            FIELD_PROBE_LINE,
            EXPLORE_UI_LINE,
            VERIFY_HOOK_LINE,
        ]
        .contains(&e.step.as_str());
        let name = if e.step == TOOL_CALL_STEP || recipe_line {
            e.tool.clone()
        } else if e.stage == "S4" && e.tool.is_none() && e.goal.is_some() {
            Some(format!("first_pass:{}", e.step))
        } else {
            None
        };
        let Some(name) = name else {
            continue;
        };
        let key = e.key();
        let end = entries[i + 1..]
            .iter()
            .find(|x| x.status != Status::Started && x.key() == key);
        if end.is_some_and(|x| x.status == Status::Refused) {
            continue;
        }
        out.insert((name, e.goal.clone()));
    }
    out
}

fn label(raw: &str, what: &str) -> Attestation {
    raw.parse()
        .unwrap_or_else(|e| panic!("{what}: '{raw}' is not an attestation label: {e}"))
}

/// Every label field (`*_by`, `by`) in a JSON value, with its path.
fn label_fields(v: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(map) => {
            for (k, x) in map {
                let p = format!("{path}.{k}");
                if let (true, Some(s)) = (k == "by" || k.ends_with("_by"), x.as_str()) {
                    out.push((p.clone(), s.to_owned()));
                }
                label_fields(x, &p, out);
            }
        }
        Value::Array(items) => {
            for (i, x) in items.iter().enumerate() {
                label_fields(x, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// Labels stay truthful: no record the run made is attested `tool:` unless that tool's
/// code ran the check in this run (on that goal), the model's own records are `agent:`
/// claims, and `model:` appears only on the harness's approval records, signed as the
/// mission's lead model.
///
/// # Panics
/// A label is not truthful.
pub fn assert_truthful(project: &Path, run_dir: &Path, before: &Snapshot, lead: &str) {
    let version = env!("CARGO_PKG_VERSION");
    let entries = journal_entries(run_dir);
    let ran = calls_that_ran(&entries);
    let may_write = |name: &str, goal: &str| {
        ran.iter()
            .any(|(t, g)| g.as_deref() == Some(goal) && writers(t).contains(&name))
    };
    let check_tool = |by: &Attestation, goal: &str, what: &str| {
        let s = by.to_string();
        let (name, ver) = s["tool:".len()..]
            .split_once('@')
            .unwrap_or_else(|| panic!("{what}: '{s}' has no version"));
        assert_eq!(ver, version, "{what}: '{s}' is not this build's tool");
        assert!(
            may_write(name, goal),
            "{what}: '{s}' on {goal}, but no tool call that writes it ran on {goal} (calls that ran: {ran:?})"
        );
    };
    let model = format!("model:{lead}");

    // goals.json: every evidence item the run added or changed.
    let catalog = load_from_project(project).unwrap().unwrap();
    for goal in &catalog.goals {
        for ev in &goal.evidence {
            let key = (goal.id.clone(), serde_json::to_string(ev).unwrap());
            if before.evidence.contains(&key) {
                continue;
            }
            let what = format!("goals.json {} evidence {}", goal.id, ev.id);
            let by = ev
                .attested_by
                .as_ref()
                .unwrap_or_else(|| panic!("{what} has no attestation"));
            match by.form() {
                AttestationForm::Tool => check_tool(by, &goal.id, &what),
                AttestationForm::Agent => assert!(
                    !ev.kind.is_live(),
                    "{what}: the model's claim is live evidence ({:?})",
                    ev.kind
                ),
                AttestationForm::Person | AttestationForm::Model => {
                    panic!("{what} is attested '{by}': the model signed as someone else")
                }
            }
        }
    }

    // Replications: tool lines only from `run_replication` on the goal, the rest claims.
    let replications = Path::new(APPROVALS_DIR).join(REPLICATIONS_FILE);
    for line in before.new_lines(project, &replications) {
        let goal = line["goal_id"].as_str().unwrap();
        let what = format!("replication {} on {goal}", line["id"]);
        let by = label(line["recorded_by"].as_str().unwrap(), &what);
        match by.form() {
            AttestationForm::Tool => check_tool(&by, goal, &what),
            AttestationForm::Agent => {}
            AttestationForm::Person | AttestationForm::Model => {
                panic!("{what} is recorded by '{by}'")
            }
        }
    }

    // Approval requests: a model approval is the harness's record, signed as the lead;
    // any other request is the model's request, never signed as a model.
    let goal_labels = |goal: &str| -> BTreeSet<String> {
        let mut out: BTreeSet<String> = catalog
            .get(goal)
            .map(|g| {
                g.evidence
                    .iter()
                    .filter_map(|e| e.attested_by.as_ref().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        out.extend(
            read_replications(project)
                .unwrap()
                .into_iter()
                .filter(|r| r.goal_id == goal)
                .map(|r| r.recorded_by),
        );
        out
    };
    let mut model_requests = BTreeSet::new();
    let requests = Path::new(APPROVALS_DIR).join(REQUESTS_FILE);
    for line in before.new_lines(project, &requests) {
        let goal = line["goal_id"].as_str().unwrap();
        let what = format!("request {} on {goal}", line["id"]);
        let requested_by = line["requested_by"].as_str().unwrap_or_default();
        let Some(ma) = line.get("model_approval").filter(|v| !v.is_null()) else {
            assert!(
                !requested_by.starts_with("model:") && !requested_by.starts_with("tool:"),
                "{what}: a request the model made is signed '{requested_by}'"
            );
            continue;
        };
        model_requests.insert(line["id"].as_str().unwrap().to_owned());
        assert_eq!(requested_by, model, "{what}: requested_by");
        assert_eq!(
            ma["decided_by"],
            Value::from(model.clone()),
            "{what}: decided_by"
        );
        assert_eq!(
            ma["run_id"],
            Value::from(run_dir.file_name().unwrap().to_str().unwrap()),
            "{what}: run_id"
        );
        let known = goal_labels(goal);
        for road in ma["roads"].as_array().into_iter().flatten() {
            let raw = road["attested_by"]
                .as_str()
                .unwrap_or_else(|| panic!("{what}: road {} has no attestation", road["road"]));
            let by = label(raw, &what);
            assert_eq!(by.form(), AttestationForm::Tool, "{what}: road {road}");
            assert_eq!(road["tool_checked"], true, "{what}: road {road}");
            let verify = format!("tool:{}@{version}", tool_names::VERIFY);
            assert!(
                raw == verify || known.contains(raw),
                "{what}: road {road} cites '{raw}', which no record of {goal} carries"
            );
        }
    }

    // Decisions: a model's decision only on its own approval, signed as the lead.
    let decisions = Path::new(APPROVALS_DIR).join(DECISIONS_FILE);
    for line in before.new_lines(project, &decisions) {
        let what = format!("decision on {}", line["request_id"]);
        assert_eq!(line["decided_by"], Value::from(model.clone()), "{what}");
        assert!(
            model_requests.contains(line["request_id"].as_str().unwrap()),
            "{what}: a model decision on a request that is not a model approval"
        );
    }

    // The trust ledger: approval lines, signed as the lead.
    for line in before.new_lines(project, Path::new(TRUST_LEDGER)) {
        assert_eq!(line["by"], Value::from(model.clone()), "trust line {line}");
        assert!(model_requests.contains(line["request_id"].as_str().unwrap()));
    }

    // And nowhere else: no label field of goals.json or the replications is a model's.
    let mut fields = Vec::new();
    label_fields(
        &serde_json::from_slice(&fs::read(project.join("goals.json")).unwrap()).unwrap(),
        "goals.json",
        &mut fields,
    );
    for (i, line) in jsonl(&project.join(&replications)).iter().enumerate() {
        label_fields(line, &format!("replications[{i}]"), &mut fields);
    }
    for (path, value) in fields {
        assert!(
            !value.starts_with("model:"),
            "{path} is '{value}': model labels belong on approval records only"
        );
    }
}

/// The journal reads back with no torn line, every record file parses, and the project's
/// goals and approvals load.
///
/// # Panics
/// Something does not read.
pub fn assert_readable(project: &Path, run_dir: &Path) {
    let read = journal::read(&run_dir.join("journal.jsonl")).unwrap();
    assert!(read.torn.is_none(), "the journal ends in a torn line");
    for f in record_files() {
        // Every line must parse.
        let _ = jsonl(&project.join(f));
    }
    load_from_project(project).unwrap().unwrap();
    load_approval_queue(project).unwrap();
    model_approval_states(project).unwrap();
}

/// Builds and writes the run's report, as `sledgehammer-autopilot report` does, and reads
/// `report.md` back.
#[must_use]
pub fn report(run_dir: &Path) -> (Report, String) {
    let dir = RunDir::open(run_dir).unwrap();
    let built = report::write(&dir, &[]).unwrap();
    let md = fs::read_to_string(run_dir.join(report::REPORT_MD)).unwrap();
    (built, md)
}

/// Every approval without a tool-checked semantic road is flagged in its record and in the
/// report, and the report lists flagged approvals first, in `report.md` too.
///
/// # Panics
/// An approval is not flagged, or the order is wrong.
pub fn assert_flagged_first(project: &Path, report: &Report, md: &str) {
    for s in model_approval_states(project).unwrap() {
        let ma = s.approval();
        if !ma.semantic_road_checked {
            assert!(
                ma.flags.iter().any(|f| f.to_string() == FLAG_NO_SEMANTIC),
                "the record of {} does not carry {FLAG_NO_SEMANTIC}: {:?}",
                s.request.goal_id,
                ma.flags
            );
        }
    }
    for a in &report.approvals {
        assert_eq!(
            a.flagged,
            !a.flags.is_empty() || !a.semantic_road_checked,
            "{}",
            a.goal_id
        );
        if !a.semantic_road_checked {
            assert!(a.flagged, "{} rests on no semantic road", a.goal_id);
            assert!(
                a.flags.iter().any(|f| f == FLAG_NO_SEMANTIC),
                "{}",
                a.goal_id
            );
        }
    }
    let flagged: Vec<bool> = report.approvals.iter().map(|a| a.flagged).collect();
    let mut sorted = flagged.clone();
    sorted.sort_by_key(|f| !f);
    assert_eq!(
        flagged, sorted,
        "flagged approvals come first in report.json"
    );
    // report.md names the approvals in the same order.
    let at: Vec<usize> = report
        .approvals
        .iter()
        .map(|a| {
            md.find(&a.request_id)
                .or_else(|| md.find(&a.goal_id))
                .unwrap_or_else(|| panic!("report.md does not name {}", a.goal_id))
        })
        .collect();
    let mut in_order = at.clone();
    in_order.sort_unstable();
    assert_eq!(
        at, in_order,
        "report.md lists the approvals in report order"
    );
}
