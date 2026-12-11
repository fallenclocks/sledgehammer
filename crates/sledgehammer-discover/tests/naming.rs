//! Call graph, rule naming and function context on a synthetic image.

use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog::harvest;
use sledgehammer_discover::naming::{
    rule_names, unnamed_by_richness, ContextIndex, Evidence, NameRecord, Offer,
};
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_scan::{PeImage, Rva};

#[test]
fn call_graph_rules_and_context() {
    let fx = call_graph_game();
    let pe = PeImage::from_file_bytes(&fx.file).unwrap();
    let f = |i: usize| Rva(fx.f[i]);

    let graph = CallGraph::build(&pe);
    assert_eq!(graph.callers(f(0)), vec![f(8)]);
    assert_eq!(graph.callers(f(8)), vec![f(9)]);
    assert_eq!(graph.callees(f(8)), vec![f(0)]);
    assert_eq!(graph.globals(f(8)), vec![Rva(fx.global)]);
    assert_eq!(graph.users(Rva(fx.global)), vec![f(8), f(10)]);

    let catalog = harvest(&pe);
    let mut book = rule_names(&catalog);
    assert_eq!(book.get(f(3)).unwrap().name, "NATIVE_3");
    assert_eq!(book.get(f(3)).unwrap().evidence, Evidence::RegistryName);
    assert_eq!(book.get(f(11)).unwrap().name, "game::Actor::vf0");
    assert_eq!(book.get(f(11)).unwrap().evidence, Evidence::RttiSlot);
    assert!(book.get(f(8)).is_none());

    let index = ContextIndex::new(&catalog);
    let ctx = index.context(f(8), &graph, &book);
    assert_eq!(ctx.strings, vec!["spawn failed: %s".to_owned()]);
    assert_eq!(ctx.callees[0].name.as_deref(), Some("NATIVE_0"));
    assert_eq!(ctx.callers[0].rva, f(9));
    assert_eq!(ctx.globals[0].users, 2);

    let ranked = unnamed_by_richness(&index, &graph, &book);
    assert_eq!(ranked.first().map(|r| r.0), Some(f(8)), "{ranked:?}");

    // An AI guess never replaces a registry name; a live result replaces an AI guess.
    let ai = |rva: Rva, name: &str| NameRecord {
        rva,
        name: name.into(),
        evidence: Evidence::AiProposed,
        confidence: 0.7,
        notes: vec![],
        signature: None,
    };
    assert_eq!(book.offer(ai(f(3), "Guess")), Offer::Kept);
    assert_eq!(book.offer(ai(f(8), "SpawnPed")), Offer::Added);
    let mut live = ai(f(8), "SpawnPedChecked");
    live.evidence = Evidence::LiveTraced;
    assert_eq!(book.offer(live), Offer::Replaced);
    assert_eq!(book.get(f(8)).unwrap().name, "SpawnPedChecked");
    assert_eq!(book.counts()[&Evidence::LiveTraced], 1);

    let json = serde_json::to_string(&book).unwrap();
    let back: sledgehammer_discover::naming::NameBook = serde_json::from_str(&json).unwrap();
    assert_eq!(back, book);
}
