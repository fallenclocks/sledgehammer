//! Compiles the mini game with MSVC (with RTTI, without optimization, so its shapes
//! match what the tools expect from real engine code). Other targets build nothing.

fn main() {
    println!("cargo:rerun-if-changed=src/mini_rpg.cpp");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        cc::Build::new()
            .cpp(true)
            .file("src/mini_rpg.cpp")
            .flag_if_supported("/std:c++17")
            .flag_if_supported("/GR")
            .flag_if_supported("/Od")
            .flag_if_supported("/EHsc")
            .compile("mini_rpg");
    }
}
