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
