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
    let added = merged.merge(full.clone());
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
    assert!(merged.merge(full.clone()).is_empty());
    assert!(merged.merge(early).is_empty());
    assert_eq!(merged.catalog.strings.len(), full.catalog.strings.len());
    assert_eq!(merged.graph, full.graph);
}
