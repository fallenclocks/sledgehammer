//! Links the `.def` for the selected proxy variant (MSVC Windows targets only).

use sledgehammer_proxy::ProxyVariant;

fn main() {
    let version = std::env::var_os("CARGO_FEATURE_PROXY_VERSION").is_some();
    let winhttp = std::env::var_os("CARGO_FEATURE_PROXY_WINHTTP").is_some();
    let dinput8 = std::env::var_os("CARGO_FEATURE_PROXY_DINPUT8").is_some();
    let variant = match (version, winhttp, dinput8) {
        (_, false, false) => ProxyVariant::Version,
        (false, true, false) => ProxyVariant::WinHttp,
        (false, false, true) => ProxyVariant::DInput8,
        // lib.rs reports the conflict with a clear compile_error!.
        _ => return,
    };
    sledgehammer_proxy::build_support::link_def(variant);
}
