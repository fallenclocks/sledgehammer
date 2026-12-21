//! Road calibration: the committed table is valid, reproducible from the fixtures and
//! complete, the local table merges over it, and bad tables fail closed.

use crate::common;
use std::fs;

use serde_json::json;
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::policy::{measured_road_error_ppm, measured_road_error_ppm_for};
use sledgehammer_autopilot::roads::{
    bound_ppm, build_table, godot_rows, judge_road_kinds, rates_of, table_json, RoadRow,
    RoadSource, RoadTable, COMMITTED_TABLE, FIXTURE_SET, GODOT_SOURCE,
};

use common::World;

#[test]
fn the_committed_table_is_the_one_the_fixtures_make() {
    let committed = RoadTable::committed().unwrap();
    let fresh = build_table().unwrap();
    assert_eq!(
        committed, fresh,
        "the committed road table is stale: run `sledgehammer-autopilot calibrate --out crates/sledgehammer-autopilot/calibration/roads.json`"
    );
    assert_eq!(COMMITTED_TABLE, table_json(&fresh).unwrap());
}

#[test]
fn the_fixture_checker_accepts_the_truth_and_the_bound_is_not_a_point_estimate() {
    let table = RoadTable::committed().unwrap();
    let row = table
        .roads
        .iter()
        .find(|r| r.kind == "orthogonal_signatures")
        .unwrap();
    assert_eq!(row.source, RoadSource::Fixture);
    assert_eq!(row.source_name, FIXTURE_SET);
    // A checker that refuses everything would show no errors: it must accept the controls.
    assert_eq!(row.true_answers, row.true_accepted);
    assert!(row.true_answers.unwrap() >= 90);
    assert!(row.trials >= 3_000, "{}", row.trials);
    // No wrong answer accepted, yet the rate shown is the 95% bound, never zero.
    assert_eq!(row.wrong, 0);
    let ppm = row.error_ppm.unwrap();
    assert!(ppm > 0 && ppm < 1_000, "{ppm}");
    assert_eq!(ppm, bound_ppm(0, row.trials));
}

#[test]
fn every_road_kind_the_judge_lists_has_a_row_and_unmeasured_ones_are_not_flagged() {
    let table = RoadTable::committed().unwrap();
    for kind in judge_road_kinds() {
        assert!(
            table.roads.iter().any(|r| r.kind == kind),
            "no row for road kind {kind}"
        );
    }
    let rates = measured_road_error_ppm().unwrap();
    for row in table.roads.iter().filter(|r| !r.measured()) {
        assert_eq!(row.error_ppm, None);
        assert!(!rates.contains_key(&row.kind), "{}", row.kind);
    }
    assert!(!rates.contains_key("struct_slice"));
    assert!(rates.contains_key("orthogonal_signatures"));
}

#[test]
fn the_godot_rows_carry_the_published_counts_and_their_citation() {
    let table = RoadTable::committed().unwrap();
    let godot: Vec<&RoadRow> = table
        .roads
        .iter()
        .filter(|r| r.source == RoadSource::Benchmark)
        .collect();
    assert_eq!(godot.len(), 5);
    assert_eq!(godot.len(), godot_rows().len());
    for row in godot {
        assert_eq!(row.source_name, GODOT_SOURCE);
        assert!(row
            .citation
            .as_deref()
            .unwrap()
            .contains("docs/BENCHMARK.md"));
        assert!(row.measured());
    }
    let fingerprint = table
        .roads
        .iter()
        .find(|r| r.kind == "match_exact_fingerprint")
        .unwrap();
    assert_eq!((fingerprint.trials, fingerprint.wrong), (7_813, 4));
    // The published 512 per million is a point estimate; the table shows the bound.
    assert!(fingerprint.error_ppm.unwrap() > 1_000);
    assert!(table.roads.iter().all(|r| r.source != RoadSource::Local));
}

fn local_table(rows: serde_json::Value) -> String {
    json!({"schema": "sledgehammer.road-calibration/1", "about": "mine", "roads": rows}).to_string()
}

fn local_row(kind: &str, trials: u64, wrong: u64) -> serde_json::Value {
    json!({
        "kind": kind, "source": "local", "source_name": "my-pc",
        "trials": trials, "wrong": wrong, "error_ppm": bound_ppm(wrong, trials)
    })
}

#[test]
fn a_local_table_replaces_the_rows_of_the_kinds_it_measures() {
    let committed = RoadTable::committed().unwrap();
    let local = RoadTable::parse(
        local_table(json!([
            local_row("match_exact_fingerprint", 200, 0),
            local_row("struct_slice", 50, 1),
        ]))
        .as_bytes(),
        true,
    )
    .unwrap();
    let rows = committed.merged(Some(&local));
    let rates = rates_of(&rows);
    assert_eq!(rates["match_exact_fingerprint"], bound_ppm(0, 200));
    assert_eq!(rates["struct_slice"], bound_ppm(1, 50));
    // The other committed rows stay.
    assert_eq!(
        rates["match_exact_rtti_slot"],
        rates_of(&committed.roads)["match_exact_rtti_slot"]
    );
    // The replaced committed row is gone; the local one names its source.
    let fingerprint: Vec<_> = rows
        .iter()
        .filter(|r| r.kind == "match_exact_fingerprint")
        .collect();
    assert_eq!(fingerprint.len(), 1);
    assert_eq!(fingerprint[0].source, RoadSource::Local);
    assert_eq!(fingerprint[0].source_name, "my-pc");
}

#[test]
fn two_sources_for_one_kind_show_the_worse_bound() {
    let mut rows = RoadTable::committed().unwrap().roads;
    let mut second = rows
        .iter()
        .find(|r| r.kind == "orthogonal_signatures")
        .unwrap()
        .clone();
    second.source = RoadSource::Benchmark;
    second.source_name = "other-bench".to_owned();
    second.trials = 100;
    second.wrong = 1;
    second.error_ppm = Some(bound_ppm(1, 100));
    rows.push(second);
    assert_eq!(rates_of(&rows)["orthogonal_signatures"], bound_ppm(1, 100));
}

#[test]
fn tables_that_do_not_hold_together_are_refused() {
    let good = local_row("struct_slice", 50, 1);
    let cases: Vec<(String, &str)> = vec![
        (
            local_table(
                json!([{"kind": "Bad Kind", "source": "local", "source_name": "x", "trials": 5, "wrong": 0, "error_ppm": bound_ppm(0, 5)}]),
            ),
            "kind must be",
        ),
        (
            local_table(json!([local_row("struct_slice", 5, 9)])),
            "above trials",
        ),
        (
            local_table(
                json!([{"kind": "struct_slice", "source": "local", "source_name": "x", "trials": 50, "wrong": 1, "error_ppm": 5}]),
            ),
            "not the 95% upper bound",
        ),
        (
            local_table(
                json!([{"kind": "struct_slice", "source": "local", "source_name": "x", "trials": 50, "wrong": 1}]),
            ),
            "error_ppm is missing",
        ),
        (
            local_table(json!([good.clone(), good.clone()])),
            "listed twice",
        ),
        (
            local_table(
                json!([{"kind": "struct_slice", "source": "local", "source_name": "x", "trials": 0, "wrong": 0}]),
            ),
            "needs trials",
        ),
        (
            local_table(
                json!([{"kind": "struct_slice", "source": "benchmark", "source_name": "x", "trials": 50, "wrong": 1, "error_ppm": bound_ppm(1, 50)}]),
            ),
            "only source = \"local\"",
        ),
        (
            local_table(
                json!([{"kind": "struct_slice", "source": "local", "source_name": "x", "trials": 50, "wrong": 1, "error_ppm": bound_ppm(1, 50), "extra": 1}]),
            ),
            "unknown field",
        ),
        (
            local_table(json!([])).replace("road-calibration/1", "road-calibration/2"),
            "schema must be",
        ),
    ];
    for (text, want) in cases {
        let err = RoadTable::parse(text.as_bytes(), true).unwrap_err();
        assert!(err.contains(want), "{want}: {err}");
    }
    // The committed table may hold no local row.
    let err = RoadTable::parse(local_table(json!([good])).as_bytes(), false).unwrap_err();
    assert!(err.contains("no source = \"local\""), "{err}");
}

#[test]
fn the_mission_names_the_local_table_and_a_bad_one_fails_closed() {
    let w = World::new("Game.exe");
    w.write_mission("");
    let plain = Mission::load(&w.mission_path).unwrap();
    assert_eq!(plain.game.road_calibration, None);
    assert_eq!(
        measured_road_error_ppm_for(&plain).unwrap(),
        measured_road_error_ppm().unwrap()
    );

    fs::write(
        w.root.join("my-roads.json"),
        local_table(json!([local_row("orthogonal_signatures", 100, 2)])),
    )
    .unwrap();
    w.write_mission("road_calibration = \"my-roads.json\"\n");
    let m = Mission::load(&w.mission_path).unwrap();
    assert_eq!(m.game.road_calibration, Some(w.root.join("my-roads.json")));
    assert_eq!(
        measured_road_error_ppm_for(&m).unwrap()["orthogonal_signatures"],
        bound_ppm(2, 100)
    );
    // The mission copy a run keeps parses back to the same mission.
    assert_eq!(
        Mission::parse(m.to_toml().unwrap().as_bytes(), &w.root).unwrap(),
        m
    );

    fs::write(w.root.join("my-roads.json"), "not json").unwrap();
    let err = measured_road_error_ppm_for(&m).unwrap_err();
    assert!(err.contains("my-roads.json"), "{err}");
    fs::remove_file(w.root.join("my-roads.json")).unwrap();
    assert!(measured_road_error_ppm_for(&m).is_err());
}
