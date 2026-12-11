//! Compiles the RTTI fixture with MSVC when building for Windows on Windows.
//! Elsewhere (Linux CI, cross-checks) the host builds without it.

fn main() {
    println!("cargo:rerun-if-changed=cpp/rtti_classes.cpp");
    println!("cargo::rustc-check-cfg=cfg(sh_rtti_fixture)");
    let target_msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let host_windows = std::env::var("HOST").is_ok_and(|h| h.contains("windows"));
    if target_msvc && host_windows {
        cc::Build::new()
            .cpp(true)
            .file("cpp/rtti_classes.cpp")
            .flag("/GR")
            .warnings(true)
            .compile("sh_dummy_rtti");
        println!("cargo:rustc-cfg=sh_rtti_fixture");
    }
}
