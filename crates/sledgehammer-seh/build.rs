//! Compiles the MSVC SEH shim. `__try`/`__except` is an MSVC extension, so the shim
//! is only built for `*-windows-msvc` targets; other targets use the Rust fallback.

fn main() {
    println!("cargo:rerun-if-changed=src/seh_guard.c");
    println!("cargo:rerun-if-changed=src/seh_test_support.c");

    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        // The test-support object is only linked into binaries that reference it
        // (the unit tests), so it never reaches a framework's DLL.
        cc::Build::new()
            .file("src/seh_guard.c")
            .file("src/seh_test_support.c")
            .warnings(true)
            .compile("sledgehammer_seh_guard");
    }
}
