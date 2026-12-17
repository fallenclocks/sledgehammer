//! One-line boot breadcrumb written by the proxy DLL so `doctor` and crash bundles can
//! diagnose failures that happen before the core DLL initializes logging.

use std::fmt::Write as _;

/// State of the core DLL's bootstrap export call recorded in a [`ProxyBreadcrumb`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapOutcome {
    /// Core DLL did not load, or the bootstrap symbol was not exported.
    NotCalled,
    /// The bootstrap symbol was entered and had not yet returned when the breadcrumb was written.
    Running,
    /// The bootstrap symbol returned an integer status code (`0` = success).
    Returned(i32),
}

impl BootstrapOutcome {
    /// Formats the outcome token for the single-line breadcrumb file.
    #[must_use]
    pub fn as_token(self) -> String {
        match self {
            Self::NotCalled => "none".to_owned(),
            Self::Running => "running".to_owned(),
            Self::Returned(rc) => rc.to_string(),
        }
    }

    /// Parses the outcome token from a breadcrumb line.
    #[must_use]
    pub fn parse_token(tok: &str) -> Option<Self> {
        match tok {
            "none" => Some(Self::NotCalled),
            "running" => Some(Self::Running),
            other => other.parse::<i32>().ok().map(Self::Returned),
        }
    }
}

/// Parsed proxy boot breadcrumb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyBreadcrumb {
    /// Unix timestamp in seconds when the proxy wrote the line.
    pub ts_unix: u64,
    /// Boot path identifier (`iat_hooks`, `export_stub`, `fallback_thread`).
    pub boot_path: String,
    /// Win32 error code from `LoadLibraryW` (`0` if the core DLL loaded).
    pub load_err: u32,
    /// Whether `GetProcAddress` located the configured bootstrap symbol.
    pub bootstrap_found: bool,
    /// Return value or in-flight state of the bootstrap call.
    pub bootstrap_rc: BootstrapOutcome,
    /// Full path the proxy attempted to load.
    pub core_path: String,
}

impl ProxyBreadcrumb {
    /// Formats this breadcrumb as a single ASCII/UTF-8 line terminated by `\n`.
    ///
    /// `core_path` is always placed last so paths containing spaces need no quoting; any
    /// stray CR/LF characters are replaced with spaces to preserve the one-line invariant.
    #[must_use]
    pub fn format_line(&self) -> String {
        let clean_path: String = self
            .core_path
            .chars()
            .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
            .collect();
        let mut out = String::with_capacity(128 + clean_path.len());
        let _ = writeln!(
            out,
            "ts_unix={} boot_path={} load_err={} bootstrap_found={} bootstrap_rc={} core_path={}",
            self.ts_unix,
            self.boot_path,
            self.load_err,
            u8::from(self.bootstrap_found),
            self.bootstrap_rc.as_token(),
            clean_path,
        );
        out
    }

    /// Parses a single-line proxy breadcrumb produced by [`Self::format_line`].
    #[must_use]
    pub fn parse_line(text: &str) -> Option<Self> {
        let line = text.lines().next()?.trim();
        let (head, core_path) = line.split_once(" core_path=")?;
        let mut ts_unix: Option<u64> = None;
        let mut boot_path: Option<String> = None;
        let mut load_err: Option<u32> = None;
        let mut bootstrap_found: Option<bool> = None;
        let mut bootstrap_rc: Option<BootstrapOutcome> = None;

        for part in head.split_ascii_whitespace() {
            let (k, v) = part.split_once('=')?;
            match k {
                "ts_unix" => ts_unix = v.parse().ok(),
                "boot_path" => boot_path = Some(v.to_owned()),
                "load_err" => load_err = v.parse().ok(),
                "bootstrap_found" => {
                    bootstrap_found = match v {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    };
                }
                "bootstrap_rc" => bootstrap_rc = BootstrapOutcome::parse_token(v),
                _ => {}
            }
        }

        Some(Self {
            ts_unix: ts_unix?,
            boot_path: boot_path?,
            load_err: load_err?,
            bootstrap_found: bootstrap_found?,
            bootstrap_rc: bootstrap_rc?,
            core_path: core_path.to_owned(),
        })
    }
}

/// Plain-English explanation of common Win32 `LoadLibraryW` error codes.
#[must_use]
pub const fn explain_win32_load_error(code: u32) -> &'static str {
    match code {
        0 => "loaded cleanly",
        2 => "the core DLL file was not found",
        3 => "the folder containing the core DLL was not found",
        5 => "access denied (check folder permissions or antivirus)",
        126 => "the core DLL or a DLL it depends on is missing",
        127 => "a required exported procedure was not found",
        193 => "the file is not a valid 64-bit Windows DLL",
        225 => "removed or blocked as malware by antivirus software",
        4551 => "blocked by a Windows code integrity policy (such as Smart App Control)",
        _ => "Windows refused to load the core DLL",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breadcrumb_round_trips_paths_with_spaces() {
        let bc = ProxyBreadcrumb {
            ts_unix: 1_765_980_000,
            boot_path: "iat_hooks".to_owned(),
            load_err: 126,
            bootstrap_found: false,
            bootstrap_rc: BootstrapOutcome::NotCalled,
            core_path: r"C:\Program Files (x86)\Steam\Fable\FableExtMods\_bin\fablex_core.dll"
                .to_owned(),
        };
        let line = bc.format_line();
        assert_eq!(line.lines().count(), 1);
        assert_eq!(ProxyBreadcrumb::parse_line(&line), Some(bc));
    }

    #[test]
    fn breadcrumb_round_trips_running_and_returned_codes() {
        for outcome in [
            BootstrapOutcome::Running,
            BootstrapOutcome::Returned(0),
            BootstrapOutcome::Returned(-3),
        ] {
            let bc = ProxyBreadcrumb {
                ts_unix: 42,
                boot_path: "fallback_thread".to_owned(),
                load_err: 0,
                bootstrap_found: true,
                bootstrap_rc: outcome,
                core_path: r"C:\Game\core.dll".to_owned(),
            };
            let line = bc.format_line();
            assert_eq!(ProxyBreadcrumb::parse_line(&line), Some(bc));
        }
    }

    #[test]
    fn explains_common_win32_codes() {
        assert!(explain_win32_load_error(126).contains("missing"));
        assert!(explain_win32_load_error(5).contains("access denied"));
        assert!(explain_win32_load_error(225).contains("malware"));
        assert!(explain_win32_load_error(4551).contains("Smart App Control"));
    }
}
