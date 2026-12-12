//! A harvest of the mapped image matches one of the file, and survives a round trip.

use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog::harvest;
use sledgehammer_discover::live::{harvest_image, Harvest};
use sledgehammer_scan::testing::{call_graph_game, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::{PeImage, Rva};

#[test]
fn mapped_harvest_matches_the_file_and_round_trips() {
    let fx = call_graph_game();
    let file = PeImage::from_file_bytes(&fx.file).unwrap();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let sha = "AB".repeat(32);
    let h = harvest_image(&mapped, &sha, "test");
    assert_eq!(h.exe_sha256, sha.to_ascii_lowercase());
    assert_eq!(h.catalog.counts(), harvest(&file).counts());
    assert_eq!(h.graph, CallGraph::build(&file).to_edges());

    let text = serde_json::to_string(&h).unwrap();
    let back: Harvest = serde_json::from_str(&text).unwrap();
    assert_eq!(back, h);
    assert!(back.check(&sha).is_ok());
    assert!(back
        .check(&"00".repeat(32))
        .unwrap_err()
        .contains("harvested from"));
    let g = back.call_graph();
    assert_eq!(g.callers(Rva(fx.f[8])), vec![Rva(fx.f[9])]);
    assert_eq!(g.users(Rva(fx.global)).len(), 2);
}

#[test]
fn merging_only_adds() {
    let fx = call_graph_game();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let sha = "cd".repeat(32);
    let full = harvest_image(&mapped, &sha, "pass 2");
    // An earlier pass that missed part of the image: one string and the calls gone.
    let mut early = full.clone();
    early.taken = "pass 1".into();
    let dropped = early.catalog.strings.pop().unwrap();
    early.graph.calls.clear();

    let mut merged = early.clone();
    let added = merged.merge(full.clone()).unwrap();
    assert_eq!(added.strings, 1);
    assert_eq!(added.call_edges, full.graph.calls.len());
    assert_eq!(added.classes, 0);
    assert_eq!(merged.taken, "pass 2");
    assert!(merged
        .catalog
        .strings
        .iter()
        .any(|s| s.text == dropped.text));
    assert_eq!(merged.graph, full.graph);

    // Merging the same thing again adds nothing; merging the smaller one loses nothing.
    assert!(merged.merge(full.clone()).unwrap().is_empty());
    assert!(merged.merge(early).unwrap().is_empty());
    assert_eq!(merged.catalog.strings.len(), full.catalog.strings.len());
    assert_eq!(merged.graph, full.graph);
}

#[test]
fn merging_preserves_later_global_writes() {
    let fx = call_graph_game();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let sha = "ef".repeat(32);
    let without_write = harvest_image(&mapped, &sha, "pass 1");
    let write = (fx.f[8], fx.global);
    assert!(without_write.graph.globals.contains(&write));
    assert!(!without_write.graph.global_writes.contains(&write));

    let mut with_write = without_write.clone();
    with_write.taken = "pass 2".into();
    with_write.graph.global_writes.push(write);

    let mut forward = without_write.clone();
    let added = forward.merge(with_write.clone()).unwrap();
    assert!(!added.is_empty());
    assert_eq!(
        added,
        sledgehammer_discover::live::MergeCounts {
            global_writes: 1,
            ..Default::default()
        }
    );
    assert!(forward.call_graph().writes(Rva(write.0), Rva(write.1)));
    assert!(forward.merge(with_write.clone()).unwrap().is_empty());
    assert!(forward.merge(without_write.clone()).unwrap().is_empty());

    let mut reverse = with_write;
    assert!(reverse.merge(without_write).unwrap().is_empty());
    assert_eq!(reverse.graph, forward.graph);

    let other_write = (fx.f[10], fx.global);
    assert!(forward.graph.globals.contains(&other_write));
    let mut left = forward.clone();
    left.graph.global_writes = vec![other_write];
    let mut right = forward;
    right.graph.global_writes = vec![write, write];
    assert_eq!(left.merge(right).unwrap().global_writes, 1);
    let mut expected = vec![write, other_write];
    expected.sort_unstable();
    assert_eq!(left.graph.global_writes, expected);
}

#[test]
fn merge_rejects_invalid_inputs_before_mutation() {
    let fx = call_graph_game();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let mut current = harvest_image(&mapped, &"12".repeat(32), "current");
    let original = current.clone();

    let wrong_build = harvest_image(&mapped, &"34".repeat(32), "wrong build");
    assert!(current
        .merge(wrong_build)
        .unwrap_err()
        .contains("harvested from"));
    assert_eq!(current, original);

    let mut wrong_format = original.clone();
    wrong_format.format += 1;
    assert!(current
        .merge(wrong_format)
        .unwrap_err()
        .contains("harvest format"));
    assert_eq!(current, original);

    let mut invalid_hash = original.clone();
    invalid_hash.exe_sha256 = "not-a-digest".into();
    assert!(current
        .merge(invalid_hash)
        .unwrap_err()
        .contains("invalid EXE SHA-256"));
    assert_eq!(current, original);

    let mut invalid_current = original.clone();
    invalid_current.exe_sha256 = "also-not-a-digest".into();
    let invalid_original = invalid_current.clone();
    assert!(invalid_current
        .merge(original.clone())
        .unwrap_err()
        .contains("invalid EXE SHA-256"));
    assert_eq!(invalid_current, invalid_original);

    let mut missing_reference = original.clone();
    missing_reference.graph.global_writes.push((1, 2));
    assert!(current
        .merge(missing_reference)
        .unwrap_err()
        .contains("without a matching reference"));
    assert_eq!(current, original);
}

#[test]
fn legacy_harvest_without_global_writes_still_merges() {
    let fx = call_graph_game();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let sha = "56".repeat(32);
    let full = harvest_image(&mapped, &sha, "new");
    let mut value = serde_json::to_value(&full).unwrap();
    let graph = value["graph"].as_object_mut().unwrap();
    graph.remove("global_writes");
    let mut legacy: Harvest = serde_json::from_value(value).unwrap();
    assert!(legacy.graph.global_writes.is_empty());

    let mut later = full;
    let write = later.graph.globals[0];
    later.graph.global_writes.push(write);
    assert_eq!(legacy.merge(later).unwrap().global_writes, 1);
    assert_eq!(legacy.graph.global_writes, vec![write]);
}
