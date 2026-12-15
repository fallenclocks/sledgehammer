use sledgehammer_discover::{
    explorer,
    project::{self, IndexOptions},
};
use std::{
    fs,
    path::{Path, PathBuf},
};
pub fn fixture(dir: &Path, shift: usize) -> (PathBuf, explorer::Report) {
    let root = dir.join("source");
    let out = dir.join("project");
    fs::create_dir_all(&root).unwrap();
    let image = sledgehammer_scan::testing::sample_game(shift, false, false)
        .builder
        .build_file();
    fs::write(root.join("sample.exe"), image).unwrap();
    for n in 0..10 {
        fs::write(root.join(format!("{n}.unknown")), b"sample").unwrap();
    }
    let run = project::run(&root, &out, &IndexOptions::default(), false, false, false).unwrap();
    let report = explorer::publish(
        &out,
        explorer::Inputs {
            run: &run,
            recordings: None,
            pilot_results: None,
            differential: None,
            comparison: None,
            investigator: None,
            import_ms: 0,
            reviewed: None,
            reserve: 0,
        },
        || false,
    )
    .unwrap();
    (out, report)
}
