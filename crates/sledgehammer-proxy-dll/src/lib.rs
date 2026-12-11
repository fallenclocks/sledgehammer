//! Sledgehammer's own proxy DLL: `version.dll` (default), `winhttp.dll`
//! (`--no-default-features --features proxy-winhttp`) or `dinput8.dll`
//! (`--no-default-features --features proxy-dinput8`).
//!
//! It loads `Sledgehammer\_bin\sledgehammer_core.dll` and calls its
//! `sledgehammer_bootstrap` export. Both can be changed at build time with the
//! `SLEDGEHAMMER_PROXY_CORE_DLL` and `SLEDGEHAMMER_PROXY_BOOTSTRAP` environment
//! variables. Frameworks build their own thin crate like this one instead, with their
//! own [`ProxyConfig`].

use sledgehammer_proxy::{ProxyConfig, ProxyVariant};

#[cfg(any(
    all(feature = "proxy-version", feature = "proxy-winhttp"),
    all(feature = "proxy-version", feature = "proxy-dinput8"),
    all(feature = "proxy-winhttp", feature = "proxy-dinput8"),
))]
compile_error!(
    "sledgehammer-proxy-dll: pick one of `proxy-version`, `proxy-winhttp`, `proxy-dinput8` (use --no-default-features)"
);

const VARIANT: ProxyVariant = if cfg!(feature = "proxy-winhttp") {
    ProxyVariant::WinHttp
} else if cfg!(feature = "proxy-dinput8") {
    ProxyVariant::DInput8
} else {
    ProxyVariant::Version
};

/// This DLL's configuration.
pub const CONFIG: ProxyConfig = {
    let mut config = ProxyConfig::SLEDGEHAMMER_DEFAULT.with_variant(VARIANT);
    if let Some(core_dll) = option_env!("SLEDGEHAMMER_PROXY_CORE_DLL") {
        config = config.with_core_dll(core_dll);
    }
    if let Some(symbol) = option_env!("SLEDGEHAMMER_PROXY_BOOTSTRAP") {
        config = config.with_bootstrap_symbol(symbol);
    }
    config
};

sledgehammer_proxy::proxy_dll!(CONFIG);

#[cfg(test)]
mod tests {
    #[test]
    fn config_is_valid() {
        assert_eq!(super::CONFIG.validate(), Ok(()));
    }
}
