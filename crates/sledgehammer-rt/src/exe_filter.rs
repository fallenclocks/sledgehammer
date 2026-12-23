// Ported from fable-ext: crates/fablex-stage/src/boot.rs @ fb986d3
//
//! Which executables a framework boots in.
//!
//! A proxy DLL in the game folder is also loaded by helper processes started from that
//! folder: crash reporters, anti-cheat installers, `rundll32`. Those must never get the
//! runtime. The proxy filters them too; this is the second line of defence, checked first
//! thing in Stage 0.

use std::fmt;

/// Helper executables that can load a proxy DLL from the game folder but are never the
/// game. Compared case-insensitively.
pub const BUILTIN_DENIED_EXES: &[&str] = &[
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

/// The framework's executable rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExeFilter {
    /// When set, boot only in these executables (file names, case-insensitive). When
    /// `None`, boot in every executable except [`BUILTIN_DENIED_EXES`] and
    /// [`ExeFilter::extra_denied`].
    pub allowed: Option<Vec<String>>,
    /// More helper executables to stay out of, such as the framework's own crash watcher.
    pub extra_denied: Vec<String>,
}

/// Why [`ExeFilter::check`] refused an executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExeRefusal {
    /// The framework has an allowlist and this executable isn't on it.
    NotAllowed {
        /// File name of the executable.
        exe: String,
    },
    /// A known helper process, not the game.
    HelperProcess {
        /// File name of the executable.
        exe: String,
    },
    /// The executable's name couldn't be determined.
    Unknown,
}

impl fmt::Display for ExeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAllowed { exe } => write!(f, "'{exe}' is not in the allowed executables"),
            Self::HelperProcess { exe } => write!(f, "'{exe}' is a helper process, not the game"),
            Self::Unknown => f.write_str("the executable's name could not be determined"),
        }
    }
}

impl ExeFilter {
    /// Only these executables.
    #[must_use]
    pub fn only<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed: Some(names.into_iter().map(Into::into).collect()),
            extra_denied: Vec::new(),
        }
    }

    /// Decides whether the runtime may boot inside `exe_file_name` (for example
    /// `Game.exe`).
    pub fn check(&self, exe_file_name: &str) -> Result<(), ExeRefusal> {
        if exe_file_name.trim().is_empty() {
            return Err(ExeRefusal::Unknown);
        }
        if let Some(allowed) = &self.allowed {
            if allowed
                .iter()
                .any(|a| a.eq_ignore_ascii_case(exe_file_name))
            {
                return Ok(());
            }
            return Err(ExeRefusal::NotAllowed {
                exe: exe_file_name.to_owned(),
            });
        }
        let denied = BUILTIN_DENIED_EXES
            .iter()
            .copied()
            .chain(self.extra_denied.iter().map(String::as_str))
            .any(|d| d.eq_ignore_ascii_case(exe_file_name));
        if denied {
            return Err(ExeRefusal::HelperProcess {
                exe: exe_file_name.to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_allow_games_and_deny_helpers() {
        let f = ExeFilter::default();
        assert!(f.check("Game.exe").is_ok());
        assert!(f.check("dummy-dx12-host.exe").is_ok());
        assert_eq!(
            f.check("CrashReportClient.exe"),
            Err(ExeRefusal::HelperProcess {
                exe: "CrashReportClient.exe".into()
            })
        );
        assert!(f.check("RUNDLL32.EXE").is_err());
        assert_eq!(f.check(""), Err(ExeRefusal::Unknown));
    }

    /// The proxy and Stage 0 are two lines of defence against the same processes, so a
    /// helper that only one of them knows gets through the other.
    #[test]
    fn stage_0_and_the_proxy_stay_out_of_the_same_programs() {
        let sorted = |names: &[&'static str]| {
            let mut names = names.to_vec();
            names.sort_unstable();
            names
        };
        assert_eq!(
            sorted(BUILTIN_DENIED_EXES),
            sorted(sledgehammer_proxy::chain::DENIED_HOST_EXES)
        );
    }

    #[test]
    fn extra_denied_names_are_refused() {
        let f = ExeFilter {
            extra_denied: vec!["framework-crashwatch.exe".into()],
            ..ExeFilter::default()
        };
        assert!(f.check("Framework-Crashwatch.exe").is_err());
        assert!(f.check("Game.exe").is_ok());
    }

    #[test]
    fn explicit_allowlist_is_exclusive_and_case_insensitive() {
        let f = ExeFilter::only(["Game.exe"]);
        assert!(f.check("game.EXE").is_ok());
        assert_eq!(
            f.check("Launcher.exe"),
            Err(ExeRefusal::NotAllowed {
                exe: "Launcher.exe".into()
            })
        );
    }
}
