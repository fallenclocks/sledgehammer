fn main() {
    let path = std::env::args().nth(1).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let image = sledgehammer_scan::PeImage::from_file_bytes(&bytes).unwrap();
    let t = std::time::Instant::now();
    let catalog = sledgehammer_index::catalog::harvest(&image);
    let graph = sledgehammer_index::callgraph::CallGraph::build(&image);
    eprintln!("catalog and graph {:.1?}", t.elapsed());
    let t = std::time::Instant::now();
    match sledgehammer_index::pieces::find(&image, &catalog, &graph) {
        Ok(p) => {
            eprintln!(
                "pieces {:.1?} {:?} {} functions {} pieces",
                t.elapsed(),
                p.linked,
                p.functions.len(),
                p.pieces.len()
            );
            println!("{}", serde_json::to_string(&p).unwrap());
        }
        Err(e) => eprintln!("refused: {e}"),
    }
}
