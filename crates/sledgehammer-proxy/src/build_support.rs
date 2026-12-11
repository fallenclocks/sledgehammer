//! Helpers for a proxy DLL crate's `build.rs`.
//!
//! A framework's thin proxy crate lists `sledgehammer-proxy` as a build-dependency and
//! calls [`link_def`] so the DLL exports exactly the system DLL's names:
//!
//! ```no_run
//! // build.rs
//! sledgehammer_proxy::build_support::link_def(sledgehammer_proxy::ProxyVariant::DInput8);
//! ```

use std::env;
use std::fs;
use std::path::PathBuf;

use crate::chain::ProxyVariant;

/// Writes the variant's `.def` to `OUT_DIR` and, when building for an MSVC Windows
/// target, passes it to the linker for the crate's `cdylib`. Does nothing for other
/// targets, so the crate still builds (as an empty library) on Linux CI.
///
/// # Panics
///
/// Panics when `OUT_DIR` is not set or the file can't be written, which only happens
/// outside a Cargo build script.
pub fn link_def(variant: ProxyVariant) {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let def_path = out_dir.join(format!("{}.def", variant.id()));
    fs::write(&def_path, variant.def_source()).expect("write proxy .def to OUT_DIR");
    println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def_path.display());
}
