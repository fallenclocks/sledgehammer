//! Projects and replication logs written before attestation existed load unchanged, and the
//! judge reads them through the legacy mapping documented in `sledgehammer_goals::attest`.
//!
//! The fixtures in `tests/fixtures/pre-attestation/` were written by the serializer as it was
//! before `attested_by` existed, for a made-up build digest.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sledgehammer_goals::approvals::{
    judge_goal, read_replications, GoalJudgement, JudgementTier, ReplicationAttempt, APPROVALS_DIR,
    REPLICATIONS_FILE,
};
use sledgehammer_goals::attest::{classify_evidence, classify_replication, RoadClass};
use sledgehammer_goals::goals::GoalCatalog;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("pre-attestation")
        .join(name)
}

fn load_catalog() -> (Vec<u8>, GoalCatalog) {
    let raw = fs::read(fixture("goals.json")).unwrap();
    let catalog = GoalCatalog::parse(&raw).unwrap();
    (raw, catalog)
}

fn load_replications() -> (String, Vec<ReplicationAttempt>) {
    let raw = fs::read_to_string(fixture("replications.jsonl")).unwrap();
    let project = tempfile::tempdir().unwrap();
    let approvals = project.path().join(APPROVALS_DIR);
    fs::create_dir_all(&approvals).unwrap();
    fs::write(approvals.join(REPLICATIONS_FILE), &raw).unwrap();
    let rows = read_replications(project.path()).unwrap();
    (raw, rows)
}

fn judge(catalog: &GoalCatalog, rows: &[ReplicationAttempt], goal_id: &str) -> GoalJudgement {
    judge_goal(catalog, catalog.get(goal_id).unwrap(), rows)
}

#[test]
fn pre_attestation_goals_file_loads_and_saves_unchanged() {
    let (raw, catalog) = load_catalog();
    assert!(!String::from_utf8_lossy(&raw).contains("attested_by"));
    assert_eq!(catalog.goals.len(), 4);
    for goal in &catalog.goals {
        for item in &goal.evidence {
            assert!(item.attested_by.is_none(), "{}", item.id);
        }
    }
    // Writing the catalog back produces the same document: nothing added, nothing dropped.
    let before: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(serde_json::to_value(&catalog).unwrap(), before);
}

#[test]
fn pre_attestation_replication_log_loads_unchanged() {
    let (raw, rows) = load_replications();
    assert_eq!(rows.len(), 8);
    for (row, line) in rows.iter().zip(raw.lines()) {
        assert!(row.attested_by.is_none(), "{}", row.id);
        let before: Value = serde_json::from_str(line).unwrap();
        assert_eq!(serde_json::to_value(row).unwrap(), before, "{}", row.id);
    }
}

#[test]
fn legacy_mapping_trusts_only_the_shapes_tool_code_wrote() {
    let (_, catalog) = load_catalog();
    let mut evidence = Vec::new();
    for goal in &catalog.goals {
        for item in &goal.evidence {
            evidence.push((
                item.id.as_str(),
                item.attestation().map(|a| a.to_string()),
                classify_evidence(item),
            ));
        }
    }
    let tool = |name: &str| Some(format!("tool:{name}@legacy"));
    assert_eq!(
        evidence,
        vec![
            // An agent's proposal: unattested, so asserted.
            ("prop-1", None, RoadClass::Asserted),
            (
                "pcode:0x00001000",
                tool("goals-decompile"),
                RoadClass::Structural
            ),
            ("prop-1", None, RoadClass::Asserted),
            // Looks like a decompile receipt but does not cite one: asserted.
            ("pcode:0x00002000", None, RoadClass::Asserted),
            // The trace rank lead is a hypothesis, never a road.
            (
                "trace-train:fixture.live:0x3000",
                tool("goals-trace-rank"),
                RoadClass::Asserted
            ),
            (
                "trace-heldout:fixture.live:0x3000",
                tool("goals-trace-confirm"),
                RoadClass::Asserted
            ),
            (
                "wp:fixture.live:0x3044",
                tool("watch-promote"),
                RoadClass::Asserted
            ),
            (
                "prop:h1:0x00004000:p0",
                tool("discover-propagate"),
                RoadClass::Structural
            ),
            (
                "conflict-1",
                tool("goals-conflict-check"),
                RoadClass::Structural
            ),
        ]
    );

    let (_, rows) = load_replications();
    let replications: Vec<(&str, Option<String>, bool)> = rows
        .iter()
        .map(|r| {
            (
                r.recorded_by.as_str(),
                r.attestation().map(|a| a.to_string()),
                classify_replication(r).is_tool_checked(),
            )
        })
        .collect();
    assert_eq!(
        replications,
        vec![
            ("auto:decompile", tool("goals-decompile"), true),
            ("auto:auto_sig", tool("goals-auto-sig"), true),
            ("cli", None, false),
            ("mcp", None, false),
            // `auto:decompile` never logged a custom probe: asserted.
            ("auto:decompile", None, false),
            ("auto:trace_confirm", tool("goals-trace-confirm"), false),
            ("auto:watch_promote", tool("goals-watch-promote"), false),
            ("auto:mcp_watch_promote", tool("mcp-watch-promote"), false),
        ]
    );
}

#[test]
fn judge_counts_legacy_tool_roads_and_lists_legacy_claims_as_asserted() {
    let (_, catalog) = load_catalog();
    let (_, rows) = load_replications();

    let tool = judge(&catalog, &rows, "fixture.tool_roads");
    assert_eq!(tool.tier, JudgementTier::NeedsHumanJudgement);
    assert_eq!(
        tool.corroboration_roads,
        vec![
            "evidence:ghidra_pcode",
            "orthogonal_signatures:pattern+string_ref"
        ]
    );
    assert_eq!(tool.asserted_roads, vec!["evidence:static_anchor"]);
    assert!(!tool.semantic_road_checked);
    let pcode = tool
        .roads
        .iter()
        .find(|r| r.road == "evidence:ghidra_pcode")
        .unwrap();
    assert_eq!(
        pcode.attested_by.as_ref().unwrap().to_string(),
        "tool:goals-decompile@legacy"
    );

    // Before attestation, this goal reached HighConfidenceReady on claims alone: an agent's
    // anchor, a look-alike decompile note, and replications logged by `cli` and `mcp`.
    let claimed = judge(&catalog, &rows, "fixture.claimed_roads");
    assert_eq!(claimed.tier, JudgementTier::NeedsHumanJudgement);
    assert!(claimed.corroboration_roads.is_empty());
    assert_eq!(
        claimed.asserted_roads,
        vec![
            "evidence:static_anchor",
            "evidence:ghidra_pcode",
            "replication:struct_slice",
            "replication:rival_elimination",
            "replication:custom_probe",
        ]
    );
    assert!(claimed
        .roads
        .iter()
        .all(|r| r.class == RoadClass::Asserted && r.attested_by.is_none() && !r.tool_checked));
    assert!(!claimed.semantic_road_checked);

    let live = judge(&catalog, &rows, "fixture.live");
    assert_eq!(live.tier, JudgementTier::NeedsHumanJudgement);
    assert_eq!(
        live.asserted_roads,
        vec!["evidence:live_watchpoint", "evidence:live_differential"]
    );
    assert!(live.corroboration_roads.is_empty());
    assert!(!live.semantic_road_checked);

    let mixed = judge(&catalog, &rows, "fixture.mixed");
    assert_eq!(mixed.tier, JudgementTier::NeedsMoreResearch);
}

#[test]
fn a_log_without_live_mutation_loads_beside_one_that_has_it() {
    // The old log, and one line of the new strategy appended: both load, the old rows keep
    // their strategies, and even a tool's mutation record remains an assertion.
    let (raw, old) = load_replications();
    assert!(old
        .iter()
        .all(|r| r.strategy != sledgehammer_goals::approvals::ReplicationStrategy::LiveMutation));
    let mut line: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
    line["id"] = "rep-1765000000099-99".into();
    line["strategy"] = "live_mutation".into();
    line["attested_by"] = "tool:mcp-live-mutation@1.0.0".into();
    let project = tempfile::tempdir().unwrap();
    let approvals = project.path().join(APPROVALS_DIR);
    fs::create_dir_all(&approvals).unwrap();
    fs::write(approvals.join(REPLICATIONS_FILE), format!("{raw}{line}\n")).unwrap();
    let rows = read_replications(project.path()).unwrap();
    assert_eq!(rows.len(), old.len() + 1);
    assert_eq!(rows[..old.len()], old[..]);
    let new = rows.last().unwrap();
    assert!(new.attested_by.is_some());
    assert_eq!(classify_replication(new), RoadClass::Asserted);
    // The same record without its attestation is only a claim.
    let mut claimed = new.clone();
    claimed.attested_by = None;
    assert_eq!(classify_replication(&claimed), RoadClass::Asserted);
}
