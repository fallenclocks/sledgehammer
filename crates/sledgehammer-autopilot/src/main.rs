//! `sledgehammer-autopilot`: the Autopilot harness command (developer-only).

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match sledgehammer_autopilot::cli::run(&args) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("sledgehammer-autopilot: {e}");
            std::process::exit(1);
        }
    }
}
