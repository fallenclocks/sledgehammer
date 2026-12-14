//! Compiles the RTTI fixture with MSVC when building for Windows on Windows.
//! Elsewhere (Linux CI, cross-checks) the host builds without it. With MSVC it also
//! exports `sh_dummy_primitives` (see `src/primitives.rs`) and `sh_dummy_lifecycle`
//! (see `src/lifecycle.rs`).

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
    // The primitives fixtures (src/primitives.rs) reach the test core through one data
    // export of the EXE.
    let target_x64 = std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64");
    if target_msvc && target_x64 {
        println!("cargo:rustc-link-arg-bin=dummy-dx12-host=/EXPORT:sh_dummy_primitives,DATA");
        println!("cargo:rustc-link-arg-bin=dummy-dx12-host=/EXPORT:sh_dummy_lifecycle,DATA");
    }
}
