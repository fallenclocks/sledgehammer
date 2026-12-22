//! Per-framework proxy configuration.
//!
//! In fable-ext these values were hard-coded (`FableExtMods\_bin\fablex_core.dll`,
//! `fablex_bootstrap`, `FABLEX_PROXY_BOOT`, ...). Here each framework's thin proxy DLL
//! supplies them as a `static` [`ProxyConfig`], so the same bootstrap code serves
//! fable-ext, backlot and Sledgehammer's own test core.

use crate::chain::ProxyVariant;

/// Everything a framework decides about its proxy DLL.
///
/// Paths use `/` or `\` and are relative to the game EXE's folder (then the proxy's own
/// folder, if that differs). An absolute path is used as is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Which system DLL the proxy stands in for. Must match the `.def` the DLL was
    /// linked with (see [`crate::build_support`]).
    pub variant: ProxyVariant,
    /// The framework's core DLL, loaded once the loader lock is released.
    pub core_dll: &'static str,
    /// Export of the core DLL called right after loading it, as
    /// `extern "C" fn() -> i32`. It should do only Stage 0 work and return quickly.
    pub bootstrap_symbol: &'static str,
    /// Environment variable set (before loading the core) to the [`BootPath`] id that
    /// triggered the bootstrap.
    ///
    /// [`BootPath`]: crate::chain::BootPath
    pub boot_path_env: &'static str,
    /// Test-only switch: when this environment variable is `1`, the proxy skips its IAT
    /// hooks and boots from the fallback thread.
    pub force_fallback_env: &'static str,
    /// Test-only file switch with the same effect as `force_fallback_env`, for launches
    /// that cannot carry an environment variable (a game started through Steam).
    pub force_fallback_marker: &'static str,
    /// Extra host EXE names (case-insensitive) that only get a pass-through proxy, such as
    /// the framework's own crash watcher.
    pub extra_denied_host_exes: &'static [&'static str],
    /// Optional relative path (from the game EXE folder, or proxy folder fallback) where
    /// the proxy writes a one-line boot breadcrumb on every launch attempt.
    pub breadcrumb_file: Option<&'static str>,
    /// Whether this proxy loads the extra DLLs named by `sledgehammer-companions.txt` or
    /// `SLEDGEHAMMER_COMPANION_CORES` (see [`crate::companions`]).
    ///
    /// Companions load outside the framework core's safety gate, so a proxy that ships to
    /// players should set this to `false`. It is fixed at build time: no file or
    /// environment variable can turn it back on.
    pub companion_cores: bool,
}

/// Problems [`ProxyConfig::validate`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// `core_dll` is empty or doesn't end in `.dll`.
    CoreDll,
    /// `bootstrap_symbol` is empty or contains a NUL.
    BootstrapSymbol,
    /// An environment variable name is empty or contains `=` or NUL.
    EnvName,
    /// `force_fallback_marker` is empty.
    Marker,
}

impl ProxyConfig {
    /// Sledgehammer's own layout, used by `sledgehammer-proxy-dll` and the test core.
    pub const SLEDGEHAMMER_DEFAULT: Self = Self {
        variant: ProxyVariant::Version,
        core_dll: "Sledgehammer/_bin/sledgehammer_core.dll",
        bootstrap_symbol: "sledgehammer_bootstrap",
        boot_path_env: "SLEDGEHAMMER_PROXY_BOOT",
        force_fallback_env: "SLEDGEHAMMER_PROXY_FORCE_FALLBACK",
        force_fallback_marker: "Sledgehammer/_selftest/force_fallback",
        extra_denied_host_exes: &["sledgehammer-crashwatch.exe"],
        breadcrumb_file: Some("Sledgehammer/_runtime/logs/proxy_boot.txt"),
        companion_cores: true,
    };

    /// fable-ext's current layout, kept identical so fable-ext can switch to this crate
    /// without changing its install layout, MO2/Vortex detection or docs.
    ///
    /// Companion cores are off, because this proxy ships to players.
    pub const FABLEX: Self = Self {
        variant: ProxyVariant::Version,
        core_dll: "FableExtMods/_bin/fablex_core.dll",
        bootstrap_symbol: "fablex_bootstrap",
        boot_path_env: "FABLEX_PROXY_BOOT",
        force_fallback_env: "FABLEX_PROXY_FORCE_FALLBACK",
        force_fallback_marker: "FableExtMods/_selftest/force_fallback",
        extra_denied_host_exes: &["fablex-crashwatch.exe"],
        breadcrumb_file: Some("FableExtMods/_runtime/logs/proxy_boot.txt"),
        companion_cores: false,
    };

    /// Returns a copy with another variant.
    #[must_use]
    pub const fn with_variant(mut self, variant: ProxyVariant) -> Self {
        self.variant = variant;
        self
    }

    /// Returns a copy with another core DLL path.
    #[must_use]
    pub const fn with_core_dll(mut self, core_dll: &'static str) -> Self {
        self.core_dll = core_dll;
        self
    }

    /// Returns a copy with another bootstrap export name.
    #[must_use]
    pub const fn with_bootstrap_symbol(mut self, symbol: &'static str) -> Self {
        self.bootstrap_symbol = symbol;
        self
    }

    /// Returns a copy with another optional breadcrumb file path.
    #[must_use]
    pub const fn with_breadcrumb_file(mut self, breadcrumb_file: Option<&'static str>) -> Self {
        self.breadcrumb_file = breadcrumb_file;
        self
    }

    /// Returns a copy that does or doesn't load companion cores.
    #[must_use]
    pub const fn with_companion_cores(mut self, companion_cores: bool) -> Self {
        self.companion_cores = companion_cores;
        self
    }

    /// Checks the values a proxy can't recover from at runtime.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let dll = self.core_dll.trim();
        if dll.is_empty() || !dll.to_ascii_lowercase().ends_with(".dll") {
            return Err(ConfigError::CoreDll);
        }
        if self.bootstrap_symbol.is_empty() || self.bootstrap_symbol.contains('\0') {
            return Err(ConfigError::BootstrapSymbol);
        }
        for env in [self.boot_path_env, self.force_fallback_env] {
            if env.is_empty() || env.contains(['=', '\0']) {
                return Err(ConfigError::EnvName);
            }
        }
        if self.force_fallback_marker.trim().is_empty() {
            return Err(ConfigError::Marker);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::join_config_path;
    use std::path::Path;

    #[test]
    fn presets_are_valid() {
        assert_eq!(ProxyConfig::SLEDGEHAMMER_DEFAULT.validate(), Ok(()));
        assert_eq!(ProxyConfig::FABLEX.validate(), Ok(()));
        for v in ProxyVariant::ALL {
            let c = ProxyConfig::SLEDGEHAMMER_DEFAULT.with_variant(v);
            assert_eq!(c.validate(), Ok(()));
            assert_eq!(c.variant, v);
        }
    }

    #[test]
    fn fablex_preset_keeps_todays_install_layout() {
        let c = ProxyConfig::FABLEX;
        assert_eq!(
            join_config_path(Path::new("/game"), c.core_dll),
            Path::new("/game/FableExtMods/_bin/fablex_core.dll")
        );
        assert_eq!(c.bootstrap_symbol, "fablex_bootstrap");
        assert!(
            join_config_path(Path::new("/game"), c.force_fallback_marker)
                .ends_with(Path::new("FableExtMods/_selftest/force_fallback"))
        );
    }

    #[test]
    fn invalid_values_are_rejected() {
        let base = ProxyConfig::SLEDGEHAMMER_DEFAULT;
        assert_eq!(base.with_core_dll("").validate(), Err(ConfigError::CoreDll));
        assert_eq!(
            base.with_core_dll("core.exe").validate(),
            Err(ConfigError::CoreDll)
        );
        assert_eq!(
            base.with_bootstrap_symbol("a\0b").validate(),
            Err(ConfigError::BootstrapSymbol)
        );
        let mut bad_env = base;
        bad_env.boot_path_env = "A=B";
        assert_eq!(bad_env.validate(), Err(ConfigError::EnvName));
        let mut bad_marker = base;
        bad_marker.force_fallback_marker = " ";
        assert_eq!(bad_marker.validate(), Err(ConfigError::Marker));
    }
}
