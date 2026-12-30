//! Dedicated screen-only helper for the local Story Mode coach.
#[cfg(windows)]
fn main() -> Result<(), String> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--story-mode"] {
        return Err("requires a loaded offline save and --story-mode".into());
    }
    sledgehammer_recorder::story_screens()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Story Mode observation requires Windows");
    std::process::exit(1);
}
