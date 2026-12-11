//! `sledgehammer-crashwatch.exe`: Sledgehammer's own crash watcher, spawned by a
//! `crashwatch::Session` whose `Config::watcher_exe` is the default. A framework that
//! ships its own watcher name builds the same three lines under that name.

fn main() {
    std::process::exit(sledgehammer_seh::crashwatch::watcher::run(
        "sledgehammer-crashwatch",
    ));
}
