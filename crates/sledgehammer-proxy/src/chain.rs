// Ported from fable-ext: crates/fablex-proxy/src/chain.rs @ fb986d3
//! Cross-platform proxy variant metadata, DLL chaining paths, host classification and
//! `.def` export tables.
//!
//! Ported from fable-ext's `fablex-proxy/src/chain.rs`. The fable-ext specific names
//! (core DLL path, bootstrap symbol, environment variables) moved into
//! [`ProxyConfig`](crate::ProxyConfig) so each framework supplies its own.

use std::path::{Path, PathBuf};

/// Embedded `version.def` used to build the `version.dll` proxy.
pub const VERSION_DEF_SOURCE: &str = include_str!("../defs/version.def");

/// Embedded `winhttp.def` used to build the `winhttp.dll` proxy.
pub const WINHTTP_DEF_SOURCE: &str = include_str!("../defs/winhttp.def");

/// Embedded `dinput8.def` used to build the `dinput8.dll` proxy.
pub const DINPUT8_DEF_SOURCE: &str = include_str!("../defs/dinput8.def");

/// Number of forwarding stubs the proxy DLL defines (`sh_stub_0` .. `sh_stub_69`).
/// Every variant's export table must fit.
pub const MAX_PROXY_EXPORTS: usize = 70;

/// Exact 17 exports of Windows `version.dll` in `.def` stub index order (`0..17`).
pub const VERSION_EXPORTS: [&str; 17] = [
    "GetFileVersionInfoA",
    "GetFileVersionInfoByHandle",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
];

/// 70 exports of Windows `winhttp.dll` in `.def` stub index order (`0..70`).
pub const WINHTTP_EXPORTS: [&str; 70] = [
    "WinHttpAddRequestHeaders",
    "WinHttpAddRequestHeadersEx",
    "WinHttpAutoProxySvcMain",
    "WinHttpCheckPlatform",
    "WinHttpCloseHandle",
    "WinHttpConnect",
    "WinHttpConnectionDeletePolicyEntries",
    "WinHttpConnectionDeleteProxyInfo",
    "WinHttpConnectionFreeNameList",
    "WinHttpConnectionFreeProxyInfo",
    "WinHttpConnectionFreeProxyList",
    "WinHttpConnectionGetNameList",
    "WinHttpConnectionGetProxyInfo",
    "WinHttpConnectionGetProxyList",
    "WinHttpConnectionSetPolicyEntries",
    "WinHttpConnectionSetProxyInfo",
    "WinHttpConnectionUpdateIfIndexTable",
    "WinHttpCrackUrl",
    "WinHttpCreateProxyResolver",
    "WinHttpCreateUrl",
    "WinHttpDetectAutoProxyConfigUrl",
    "WinHttpFreeProxyResult",
    "WinHttpFreeProxyResultEx",
    "WinHttpFreeProxySettings",
    "WinHttpFreeProxySettingsEx",
    "WinHttpGetDefaultProxyConfiguration",
    "WinHttpGetIEProxyConfigForCurrentUser",
    "WinHttpGetProxyForUrl",
    "WinHttpGetProxyForUrlEx",
    "WinHttpGetProxyForUrlEx2",
    "WinHttpGetProxyForUrlHvsi",
    "WinHttpGetProxyResult",
    "WinHttpGetProxyResultEx",
    "WinHttpGetProxySettingsEx",
    "WinHttpGetProxySettingsResultEx",
    "WinHttpGetTunnelSocket",
    "WinHttpOpen",
    "WinHttpOpenRequest",
    "WinHttpPacJsWorkerCallback",
    "WinHttpProbeConnectivity",
    "WinHttpQueryAuthSchemes",
    "WinHttpQueryConnectionGroup",
    "WinHttpQueryDataAvailable",
    "WinHttpQueryHeaders",
    "WinHttpQueryHeadersEx",
    "WinHttpQueryOption",
    "WinHttpReadData",
    "WinHttpReadDataEx",
    "WinHttpReceiveResponse",
    "WinHttpRegisterProxyChangeNotification",
    "WinHttpResetAutoProxy",
    "WinHttpSaveProxyCredentials",
    "WinHttpSendRequest",
    "WinHttpSetCredentials",
    "WinHttpSetDefaultProxyConfiguration",
    "WinHttpSetOption",
    "WinHttpSetProxySettingsEx",
    "WinHttpSetStatusCallback",
    "WinHttpSetTimeouts",
    "WinHttpTimeFromSystemTime",
    "WinHttpTimeToSystemTime",
    "WinHttpUnregisterProxyChangeNotification",
    "WinHttpWebSocketClose",
    "WinHttpWebSocketCompleteUpgrade",
    "WinHttpWebSocketQueryCloseStatus",
    "WinHttpWebSocketReceive",
    "WinHttpWebSocketSend",
    "WinHttpWebSocketShutdown",
    "WinHttpWriteData",
    "WinHttpWriteProxySettings",
];
/// Exports of Windows `dinput8.dll` in `.def` stub index order (`0..6`).
///
/// The four COM registration exports are `PRIVATE` in the `.def`, as in the system DLL.
/// `GetdfDIJoystick` is missing from some older Windows builds; a stub whose upstream
/// export is missing returns 0.
pub const DINPUT8_EXPORTS: [&str; 6] = [
    "DirectInput8Create",
    "DllCanUnloadNow",
    "DllGetClassObject",
    "DllRegisterServer",
    "DllUnregisterServer",
    "GetdfDIJoystick",
];

/// Supported Windows system DLL proxy identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyVariant {
    /// `version.dll` proxy.
    Version,
    /// `winhttp.dll` proxy.
    WinHttp,
    /// `dinput8.dll` proxy (backlot / RAGE titles).
    DInput8,
}

impl ProxyVariant {
    /// Every supported variant.
    pub const ALL: [Self; 3] = [Self::Version, Self::WinHttp, Self::DInput8];

    /// Returns the short variant identifier (`"version"`, `"winhttp"` or `"dinput8"`).
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::WinHttp => "winhttp",
            Self::DInput8 => "dinput8",
        }
    }

    /// Returns the optional adjacent chain DLL name (`version_chain.dll`, ...).
    #[must_use]
    pub const fn chain_dll_name(self) -> &'static str {
        match self {
            Self::Version => "version_chain.dll",
            Self::WinHttp => "winhttp_chain.dll",
            Self::DInput8 => "dinput8_chain.dll",
        }
    }

    /// Returns the System32 DLL name this proxy stands in for (`version.dll`, ...).
    #[must_use]
    pub const fn system_dll_name(self) -> &'static str {
        match self {
            Self::Version => "version.dll",
            Self::WinHttp => "winhttp.dll",
            Self::DInput8 => "dinput8.dll",
        }
    }

    /// Returns the ordered exported symbol list matching the stub indices in the `.def`.
    #[must_use]
    pub const fn export_names(self) -> &'static [&'static str] {
        match self {
            Self::Version => &VERSION_EXPORTS,
            Self::WinHttp => &WINHTTP_EXPORTS,
            Self::DInput8 => &DINPUT8_EXPORTS,
        }
    }

    /// Returns the `.def` source for this variant.
    #[must_use]
    pub const fn def_source(self) -> &'static str {
        match self {
            Self::Version => VERSION_DEF_SOURCE,
            Self::WinHttp => WINHTTP_DEF_SOURCE,
            Self::DInput8 => DINPUT8_DEF_SOURCE,
        }
    }

    /// Looks a variant up by its system DLL name or id, case-insensitively
    /// (`"dinput8.dll"`, `"WINHTTP"`).
    #[must_use]
    pub fn from_dll_name(name: &str) -> Option<Self> {
        let name = name.trim();
        Self::ALL.into_iter().find(|v| {
            name.eq_ignore_ascii_case(v.system_dll_name()) || name.eq_ignore_ascii_case(v.id())
        })
    }
}

/// Executables that must never get the runtime even though they may load the proxy
/// (helpers that ship next to game executables and load the proxied DLL from the same
/// folder). Compared case-insensitively against the host EXE file name.
///
/// Frameworks add their own helpers (such as their crash watcher) through
/// [`ProxyConfig::extra_denied_host_exes`](crate::ProxyConfig::extra_denied_host_exes).
/// This is the proxy's coarse first gate; the framework's own allowlist makes the final
/// call on whether a candidate host really is the game.
pub const DENIED_HOST_EXES: &[&str] = &[
    // Crash reporters.
    "crashreportclient.exe",
    "crashpad_handler.exe",
    "unitycrashhandler64.exe",
    "werfault.exe",
    "steamerrorreporter.exe",
    "steamerrorreporter64.exe",
    "sledgehammer-crashwatch.exe",
    "bssndrpt64.exe",
    // Anti-cheat bootstrappers and launchers.
    "start_protected_game.exe",
    "easyanticheat_setup.exe",
    "easyanticheat_eos_setup.exe",
    "beservice.exe",
    "beservice_x64.exe",
    // Generic Windows hosts that can be pointed at a game folder.
    "rundll32.exe",
    "regsvr32.exe",
    "dllhost.exe",
];

/// What the proxy does in a given host process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostVerdict {
    /// Pure pass-through proxy: no IAT hooks, no runtime. Carries the matched entry.
    Passthrough(&'static str),
    /// Possible game host; the framework's allowlist makes the final call.
    Candidate,
}

/// Classifies the host by its EXE path or file name (case-insensitive, `\` or `/`),
/// against [`DENIED_HOST_EXES`] and the framework's `extra_denied` list.
#[must_use]
pub fn classify_host_exe(exe_path: &str, extra_denied: &[&'static str]) -> HostVerdict {
    let name = exe_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(exe_path)
        .trim();
    if name.is_empty() {
        return HostVerdict::Passthrough("<unknown host>");
    }
    for denied in DENIED_HOST_EXES.iter().chain(extra_denied.iter()) {
        if name.eq_ignore_ascii_case(denied) {
            return HostVerdict::Passthrough(denied);
        }
    }
    HostVerdict::Candidate
}

/// How the runtime gets bootstrapped once the loader lock is released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapPlan {
    /// At least one host IAT slot was patched; the first hooked call boots the runtime.
    IatHooks,
    /// No IAT slot could be patched (imports hidden, packed or resolved at runtime), or the
    /// fallback was forced: a thread started from `DllMain` boots the runtime as soon as
    /// the loader lock is released.
    FallbackThread,
}

/// Chooses the bootstrap path from the number of patched IAT slots.
#[must_use]
pub const fn plan_bootstrap(patched_slots: usize, force_fallback: bool) -> BootstrapPlan {
    if force_fallback || patched_slots == 0 {
        BootstrapPlan::FallbackThread
    } else {
        BootstrapPlan::IatHooks
    }
}

/// Which trigger performed the bootstrap (value of the config's `boot_path_env`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPath {
    /// A hooked host IAT import (`GetSystemTimeAsFileTime`, `GetCommandLineW`, ...).
    Iat,
    /// One of the proxy's own forwarded exports.
    ExportStub,
    /// The fallback thread.
    FallbackThread,
}

impl BootPath {
    /// Value written to the config's `boot_path_env`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Iat => "iat",
            Self::ExportStub => "export-stub",
            Self::FallbackThread => "fallback-thread",
        }
    }
}

/// Joins a configured path onto `base`. `rel` may use `/` or `\` separators; an absolute
/// `rel` (on the host platform) replaces `base`.
#[must_use]
pub fn join_config_path(base: &Path, rel: &str) -> PathBuf {
    if Path::new(rel).is_absolute() {
        return PathBuf::from(rel);
    }
    let mut out = base.to_path_buf();
    for part in rel.split(['/', '\\']).filter(|p| !p.is_empty()) {
        out.push(part);
    }
    out
}

/// Returns ordered candidate paths to resolve the real upstream system/chain DLL.
///
/// Adjacent chaining (`<proxy_dir>\<variant>_chain.dll`, e.g. `version_chain.dll`)
/// is checked before `<system_dir>\<variant>.dll` resolved via `GetSystemDirectoryW`.
#[must_use]
pub fn proxy_chain_candidates(
    proxy_dir: Option<&Path>,
    system_dir: &Path,
    variant: ProxyVariant,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(2);
    if let Some(dir) = proxy_dir {
        out.push(dir.join(variant.chain_dll_name()));
    }
    out.push(system_dir.join(variant.system_dll_name()));
    out
}

/// Parses an MSVC `.def` `EXPORTS` block into `(export_name, stub_target)` pairs.
#[must_use]
pub fn parse_def_exports(def_text: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut in_exports = false;

    for raw in def_text.lines() {
        let uncommented = raw.split(';').next().unwrap_or("").trim();
        if uncommented.is_empty() {
            continue;
        }
        let head = uncommented
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if head == "EXPORTS" {
            in_exports = true;
            let rest = uncommented[7..].trim();
            if rest.is_empty() {
                continue;
            }
            if let Some(entry) = parse_export_token(rest) {
                out.push(entry);
            }
            continue;
        }
        if matches!(
            head.as_str(),
            "NAME"
                | "LIBRARY"
                | "DESCRIPTION"
                | "STACKSIZE"
                | "HEAPSIZE"
                | "SECTIONS"
                | "SEGMENTS"
                | "VERSION"
                | "STUB"
                | "IMPORTS"
        ) {
            in_exports = false;
            continue;
        }
        if in_exports {
            if let Some(entry) = parse_export_token(uncommented) {
                out.push(entry);
            }
        }
    }

    out
}

fn parse_export_token(line: &str) -> Option<(String, Option<String>)> {
    let first = line.split_whitespace().next()?;
    if first.is_empty() || first.starts_with('@') {
        return None;
    }
    if let Some((name, target)) = first.split_once('=') {
        Some((name.trim().to_string(), Some(target.trim().to_string())))
    } else {
        Some((first.trim().to_string(), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn check_def(variant: ProxyVariant) {
        let parsed = parse_def_exports(variant.def_source());
        let expected = variant.export_names();
        assert_eq!(parsed.len(), expected.len(), "{}", variant.id());
        assert!(expected.len() <= MAX_PROXY_EXPORTS);
        let mut seen = HashSet::new();
        for (idx, ((name, target), expected)) in parsed.iter().zip(expected.iter()).enumerate() {
            assert_eq!(name, expected);
            assert!(seen.insert(name.as_str()), "duplicate {name}");
            let expected_stub = format!("sh_stub_{idx}");
            assert_eq!(target.as_deref(), Some(expected_stub.as_str()));
            let lower = target.as_deref().unwrap_or("").to_ascii_lowercase();
            assert!(!lower.contains("system32") && !lower.contains("c:\\windows"));
        }
    }

    #[test]
    fn version_def_matches_exact_export_table_order() {
        check_def(ProxyVariant::Version);
    }

    #[test]
    fn winhttp_def_matches_exact_export_table_order() {
        check_def(ProxyVariant::WinHttp);
        assert!(WINHTTP_EXPORTS.len() >= 53);
    }

    #[test]
    fn dinput8_def_matches_exact_export_table_order() {
        check_def(ProxyVariant::DInput8);
        assert_eq!(DINPUT8_EXPORTS[0], "DirectInput8Create");
    }

    #[test]
    fn def_library_names_match_variants() {
        for v in ProxyVariant::ALL {
            let first = v
                .def_source()
                .lines()
                .find(|l| !l.trim_start().starts_with(';'))
                .unwrap_or("");
            assert_eq!(first.trim(), format!("LIBRARY {}", v.id()));
        }
    }

    #[test]
    fn variants_resolve_by_dll_name() {
        assert_eq!(
            ProxyVariant::from_dll_name("DINPUT8.DLL"),
            Some(ProxyVariant::DInput8)
        );
        assert_eq!(
            ProxyVariant::from_dll_name("winhttp"),
            Some(ProxyVariant::WinHttp)
        );
        assert_eq!(ProxyVariant::from_dll_name("d3d11.dll"), None);
    }

    #[test]
    fn chain_candidates_prioritize_chain_dll_before_system_dir() {
        let proxy_dir = Path::new("/game/bin");
        let sys_dir = Path::new("/windows/system32");
        for v in ProxyVariant::ALL {
            assert_eq!(
                proxy_chain_candidates(Some(proxy_dir), sys_dir, v),
                vec![
                    proxy_dir.join(v.chain_dll_name()),
                    sys_dir.join(v.system_dll_name()),
                ]
            );
        }
        assert_eq!(
            proxy_chain_candidates(None, sys_dir, ProxyVariant::DInput8),
            vec![PathBuf::from("/windows/system32/dinput8.dll")]
        );
    }

    #[test]
    fn helper_processes_get_a_passthrough_proxy() {
        for exe in [
            r"C:\Games\Fable\CrashReportClient.exe",
            "D:/steam/steamapps/common/x/START_PROTECTED_GAME.EXE",
            "werfault.exe",
            "",
        ] {
            assert!(
                matches!(classify_host_exe(exe, &[]), HostVerdict::Passthrough(_)),
                "{exe} should be passthrough"
            );
        }
        for exe in [
            r"C:\Games\Fable\Fable.exe",
            r"C:\Games\Cyberpunk 2077\bin\x64\Cyberpunk2077.exe",
            "RDR2.exe",
            "dummy-dx12-host.exe",
        ] {
            assert_eq!(classify_host_exe(exe, &[]), HostVerdict::Candidate, "{exe}");
        }
    }

    #[test]
    fn framework_helpers_are_denied_through_config() {
        let extra: &[&'static str] = &["fablex-crashwatch.exe"];
        assert_eq!(
            classify_host_exe(r"C:\Games\Fable\FableX-CrashWatch.exe", extra),
            HostVerdict::Passthrough("fablex-crashwatch.exe")
        );
        assert_eq!(
            classify_host_exe(r"C:\Games\Fable\fablex-crashwatch.exe", &[]),
            HostVerdict::Candidate
        );
    }

    #[test]
    fn hidden_iat_falls_back_to_the_bootstrap_thread() {
        assert_eq!(plan_bootstrap(0, false), BootstrapPlan::FallbackThread);
        assert_eq!(plan_bootstrap(3, false), BootstrapPlan::IatHooks);
        assert_eq!(plan_bootstrap(3, true), BootstrapPlan::FallbackThread);
        assert_eq!(BootPath::FallbackThread.id(), "fallback-thread");
    }

    #[test]
    fn config_paths_accept_either_separator() {
        let base = Path::new("/game");
        let want = Path::new("/game/FableExtMods/_bin/fablex_core.dll");
        assert_eq!(
            join_config_path(base, "FableExtMods/_bin/fablex_core.dll"),
            want
        );
        assert_eq!(
            join_config_path(base, r"FableExtMods\_bin\fablex_core.dll"),
            want
        );
        let abs = if cfg!(windows) {
            r"C:\abs\core.dll"
        } else {
            "/abs/core.dll"
        };
        assert_eq!(join_config_path(base, abs), Path::new(abs));
    }
}
