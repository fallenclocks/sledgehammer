// Ported from fable-ext: crates/fablex-stage/src/safety_gate.rs @ fb986d3

//! Gathers [`GateInputs`] from the running process.

use std::path::{Path, PathBuf};

use crate::{
    evaluate, recheck, GateInputs, GatePolicy, KillSwitchSource, OnlineState, Recheck, Verdict,
    ANTI_CHEAT_FILES, STORE_MARKER_FILES,
};

/// What a framework tells the gate about itself: where its kill switches live and its
/// [`GatePolicy`]. The framework reads its own config file and fills this in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateProfile {
    /// Environment variable that disables the framework when set to `1`
    /// (fable-ext: `FABLEX_DISABLE`).
    pub kill_switch_env: Option<String>,
    /// Files whose existence disables the framework
    /// (fable-ext: `FableExtMods/_config/DISABLE_FABLEX`).
    pub kill_switch_files: Vec<PathBuf>,
    /// The framework's own config turned the kill switch on.
    pub kill_switch_config: bool,
    /// Framework policy.
    pub policy: GatePolicy,
}

impl GateProfile {
    /// Checks the kill-switch sources: environment first, then files, then config.
    #[must_use]
    pub fn read_kill_switch(&self) -> Option<KillSwitchSource> {
        if let Some(var) = &self.kill_switch_env {
            if std::env::var_os(var).is_some_and(|v| v == "1") {
                return Some(KillSwitchSource::Env);
            }
        }
        if self.kill_switch_files.iter().any(|f| f.exists()) {
            return Some(KillSwitchSource::File);
        }
        self.kill_switch_config.then_some(KillSwitchSource::Config)
    }
}

/// Entries of `dir` whose names match `names`, case-insensitively, sorted.
fn files_present(dir: &Path, names: &[&str]) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| names.iter().any(|m| n.eq_ignore_ascii_case(m)))
        .collect();
    found.sort();
    found
}

/// Command-line arguments without the program name. Non-UTF-8 arguments are converted
/// lossily rather than panicking inside the game.
fn launch_args() -> Vec<String> {
    std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// Gathers [`GateInputs`] for the current process.
///
/// `exe_path` is the host EXE. `online` comes from the framework (use
/// [`OnlineState::Unknown`] in Stage 0).
#[must_use]
pub fn probe(exe_path: &Path, profile: &GateProfile, online: OnlineState) -> GateInputs {
    let modules = platform::loaded_module_names();
    GateInputs {
        is_packaged_process: platform::is_packaged_process(),
        modules_unreadable: modules.is_none(),
        loaded_modules: modules.unwrap_or_default(),
        launch_args: launch_args(),
        kill_switch: profile.read_kill_switch(),
        online,
        policy: profile.policy.clone(),
        ..probe_folder(exe_path)
    }
}

/// Gathers what the files next to `exe_path` show, for a process other than this one. The
/// caller fills in what only that process knows: modules, arguments, package identity.
#[must_use]
pub fn probe_folder(exe_path: &Path) -> GateInputs {
    let exe_dir = exe_path.parent().unwrap_or(Path::new("."));
    GateInputs {
        exe_path: exe_path.to_path_buf(),
        store_marker_files: files_present(exe_dir, STORE_MARKER_FILES),
        anti_cheat_files: files_present(exe_dir, ANTI_CHEAT_FILES),
        ..GateInputs::default()
    }
}

/// Stage 0 entry point: probes this process and evaluates.
#[must_use]
pub fn evaluate_current_process(profile: &GateProfile, online: OnlineState) -> Verdict {
    let exe = std::env::current_exe().unwrap_or_default();
    evaluate(&probe(&exe, profile, online))
}

/// Stage 1 entry point (first `Present`), and for later online-state changes: probes this
/// process again and compares with the earlier verdict. See [`recheck`].
#[must_use]
pub fn recheck_current_process(
    previous: &Verdict,
    profile: &GateProfile,
    online: OnlineState,
) -> Recheck {
    let exe = std::env::current_exe().unwrap_or_default();
    recheck(previous, &probe(&exe, profile, online))
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use core::ffi::c_void;

    pub(super) type Handle = *mut c_void;
    type HModule = *mut c_void;

    const APPMODEL_ERROR_NO_PACKAGE: i32 = 15700;
    const MAX_PATH: usize = 260;
    /// Windows documents that listing modules can fail while one loads or unloads.
    const LIST_ATTEMPTS: usize = 8;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentPackageFullName(len: *mut u32, name: *mut u16) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn K32EnumProcessModules(
            process: Handle,
            modules: *mut HModule,
            cb: u32,
            needed: *mut u32,
        ) -> i32;
        fn K32GetModuleBaseNameW(
            process: Handle,
            module: HModule,
            name: *mut u16,
            size: u32,
        ) -> u32;
    }

    /// `true` when the process has package identity (Store / MSIXVC / GDK). Any answer
    /// other than "no package" counts as packaged, so an error fails closed.
    pub(super) fn is_packaged_process() -> bool {
        let mut len = 0u32;
        // SAFETY: Asking for the required length with a null buffer and a zero length is
        // documented usage; `len` is a valid, writable u32.
        let rc = unsafe { GetCurrentPackageFullName(&mut len, core::ptr::null_mut()) };
        rc != APPMODEL_ERROR_NO_PACKAGE
    }

    /// Lowercase base names of all modules loaded in this process, or `None` when Windows
    /// doesn't give the whole list.
    pub(super) fn loaded_module_names() -> Option<Vec<String>> {
        // SAFETY: Returns a pseudo-handle for the current process; it needs no closing.
        module_names(unsafe { GetCurrentProcess() })
    }

    pub(super) fn module_names(process: Handle) -> Option<Vec<String>> {
        let modules = module_handles(process)?;
        let mut out = Vec::with_capacity(modules.len());
        let mut buf = [0u16; MAX_PATH];
        for module in modules {
            // SAFETY: `module` came from K32EnumProcessModules (a module that has since
            // unloaded makes the call fail and return 0), and `buf` is writable for
            // `buf.len()` UTF-16 units.
            let n = unsafe {
                K32GetModuleBaseNameW(process, module, buf.as_mut_ptr(), buf.len() as u32)
            } as usize;
            if n > 0 {
                out.push(String::from_utf16_lossy(&buf[..n.min(buf.len())]).to_ascii_lowercase());
            }
        }
        // The EXE itself is always a module, so no name at all is a failure too.
        (!out.is_empty()).then_some(out)
    }

    fn module_handles(process: Handle) -> Option<Vec<HModule>> {
        let mut modules: Vec<HModule> = vec![core::ptr::null_mut(); 1024];
        // Modules can load between calls, so grow and retry a few times.
        for _ in 0..LIST_ATTEMPTS {
            let cb =
                u32::try_from(modules.len() * core::mem::size_of::<HModule>()).unwrap_or(u32::MAX);
            let mut needed = 0u32;
            // SAFETY: `modules` is writable for `cb` bytes and `needed` is a valid u32.
            let ok =
                unsafe { K32EnumProcessModules(process, modules.as_mut_ptr(), cb, &mut needed) };
            if ok == 0 {
                continue;
            }
            let total = needed as usize / core::mem::size_of::<HModule>();
            if total <= modules.len() {
                modules.truncate(total);
                return Some(modules);
            }
            modules.resize(total + 64, core::ptr::null_mut());
        }
        None
    }
}

#[cfg(not(windows))]
mod platform {
    pub(super) fn is_packaged_process() -> bool {
        false
    }

    pub(super) fn loaded_module_names() -> Option<Vec<String>> {
        Some(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GateReasonKind, SafetyMode};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sledgehammer-gate-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn probe_reads_kill_switch_file_and_markers_from_disk() {
        let tmp = TempDir::new("probe");
        let game = tmp.0.join("game");
        let config = game.join("FrameworkMods").join("_config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(game.join("EasyAntiCheat")).unwrap();
        std::fs::write(game.join("MicrosoftGame.Config"), "<Game/>").unwrap();
        let exe = game.join("Game.exe");

        let mut profile = GateProfile {
            kill_switch_files: vec![config.join("DISABLE_FRAMEWORK")],
            ..GateProfile::default()
        };
        profile.policy.recon_enabled = true;

        let i = probe(&exe, &profile, OnlineState::Unknown);
        assert_eq!(i.store_marker_files, ["MicrosoftGame.Config"]);
        assert_eq!(i.anti_cheat_files, ["EasyAntiCheat"]);
        assert_eq!(i.kill_switch, None);
        assert!(i.policy.recon_enabled);
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::PassiveRecon);
        let kinds: Vec<_> = v.findings.iter().map(|f| f.reason.kind()).collect();
        assert_eq!(
            kinds,
            [GateReasonKind::StoreBuild, GateReasonKind::AntiCheatFiles]
        );

        std::fs::write(config.join("DISABLE_FRAMEWORK"), "").unwrap();
        let i = probe(&exe, &profile, OnlineState::Unknown);
        assert_eq!(i.kill_switch, Some(KillSwitchSource::File));
        assert_eq!(evaluate(&i).mode, SafetyMode::Disabled);
    }

    #[test]
    fn kill_switch_sources_in_order() {
        // A variable name unique to this test, so parallel tests can't see it.
        let var = format!("SLEDGEHAMMER_GATE_TEST_DISABLE_{}", std::process::id());
        let mut profile = GateProfile {
            kill_switch_env: Some(var.clone()),
            ..GateProfile::default()
        };
        assert_eq!(profile.read_kill_switch(), None);
        profile.kill_switch_config = true;
        assert_eq!(profile.read_kill_switch(), Some(KillSwitchSource::Config));
        std::env::set_var(&var, "0");
        assert_eq!(profile.read_kill_switch(), Some(KillSwitchSource::Config));
        std::env::set_var(&var, "1");
        assert_eq!(profile.read_kill_switch(), Some(KillSwitchSource::Env));
        std::env::remove_var(&var);
    }

    #[cfg(windows)]
    #[test]
    fn a_module_list_windows_refuses_to_give_is_reported_as_unreadable() {
        // No process has a null handle, so Windows refuses the call.
        assert_eq!(platform::module_names(core::ptr::null_mut()), None);
    }

    #[test]
    fn current_process_probe_runs_and_arms_on_a_clean_host() {
        // CI hosts load no anti-cheat and aren't packaged; the test binary takes no online flags.
        let v = evaluate_current_process(&GateProfile::default(), OnlineState::Unknown);
        assert!(v.is_armed(), "{v}");
        #[cfg(windows)]
        {
            let modules = platform::loaded_module_names().unwrap();
            assert!(modules.iter().any(|m| m == "kernel32.dll"), "{modules:?}");
        }
        let r = recheck_current_process(&v, &GateProfile::default(), OnlineState::Online);
        assert!(r.must_disarm);
        assert_eq!(r.verdict.mode, SafetyMode::Disabled);
    }
}
