fn main() {
    let a: Vec<String> = std::env::args().collect();
    let b = std::fs::read(&a[1]).unwrap();
    let i = sledgehammer_scan::PeImage::from_file_bytes(&b).unwrap();
    let t = std::time::Instant::now();
    let r = sledgehammer_index::self_names::learn(&i, "00");
    eprintln!(
        "{:?} functions {} texts {} | names {} {:?}",
        t.elapsed(),
        r.functions_seen,
        r.functions_with_texts,
        r.names.len(),
        r.note
    );
    let mut v = serde_json::to_value(&r).unwrap();
    v["base"] = i.image_base().into();
    std::fs::write(&a[2], serde_json::to_vec(&v).unwrap()).unwrap();
}
