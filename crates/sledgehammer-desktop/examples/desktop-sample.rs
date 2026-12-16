//! Standalone fixture writer for testing the read-only desktop app.
#[path = "../src/fixture.rs"]
mod fixture;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("Supply a new folder for the two sample projects")?,
    );
    std::fs::create_dir(&root)?;
    for (name, shift) in [("a", 0), ("b", 16)] {
        let (project, _) = fixture::fixture(&root.join(name), shift);
        println!("{}", project.display());
    }
    Ok(())
}
