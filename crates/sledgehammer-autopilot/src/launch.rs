//! How the session driver ([`crate::live_session`]) starts the game: the self-test
//! harness or the owner's own program, or nothing at all when it attaches to a copy
//! that already runs.
//!
//! * [`SelfTestLauncher`] runs `powershell.exe -NoProfile -ExecutionPolicy Bypass -File
//!   <selftest>\selftest.ps1` with the mission's game profile, the install root, the
//!   bundle's `bin\`, an output folder in the run folder, `-Scenario record`,
//!   `-RecordMinutes <session_minutes>`, `-NoOpen` and `-NoTranscribe`, and by kind:
//!   `trace` adds `-AiSession`, `watch` adds `-AiSession -WatchOnly`, `harvest` adds
//!   `-HarvestOnly` (with [`HARVEST_SECONDS`]: the self-test refuses `-HarvestOnly` with
//!   no harvest).
//! * [`ProgramLauncher`] runs `[live] launcher` with `--exe <exe> --kind <kind>
//!   --minutes <n> --out <dir>`.
//!
//! The child runs in a process group of its own and is ended with its whole tree, the
//! way the model runner ends `claude` (`runner::kill_tree`). A game that Steam starts is
//! Steam's child, not the launcher's: the self-test closes it, and the next launch is
//! refused while a copy still runs ([`crate::preflight`]).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::mission::Mission;

/// Seconds of harvest a `harvest` session asks the self-test for: its own default for
/// a live session (`scripts/live-session.ps1`). `-HarvestOnly` needs more than 0.
pub const HARVEST_SECONDS: u32 = 30;

/// What a live session is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// An AI session with the stack sampler: a trace of what the model plays.
    Trace,
    /// An AI session with watchpoints only, no sampler.
    Watch,
    /// One in-process harvest pass, then the game closes. No live link.
    Harvest,
    /// No launch: the owner's running copy, through its live link.
    Attach,
}

impl SessionKind {
    /// The word used in the tools, the records and on the launcher's command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Watch => "watch",
            Self::Harvest => "harvest",
            Self::Attach => "attach",
        }
    }

    /// Reads a kind word.
    ///
    /// # Errors
    /// Not one of `trace`, `watch`, `harvest`, `attach`.
    pub fn parse(word: &str) -> Result<Self, String> {
        match word {
            "trace" => Ok(Self::Trace),
            "watch" => Ok(Self::Watch),
            "harvest" => Ok(Self::Harvest),
            "attach" => Ok(Self::Attach),
            other => Err(format!(
                "kind {other:?} must be trace, watch, harvest or attach"
            )),
        }
    }

    /// Whether the game answers on its live link in this kind of session. A
    /// harvest-only self-test opens no link.
    #[must_use]
    pub const fn has_link(self) -> bool {
        !matches!(self, Self::Harvest)
    }
}

/// How the game was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LauncherKind {
    /// The self-test harness.
    Selftest,
    /// The mission's `[live] launcher` program.
    Program,
    /// Nothing was started: the session attached to a running copy.
    Attach,
}

/// One launch to make.
#[derive(Debug, Clone, Copy)]
pub struct LaunchRequest<'a> {
    /// The session's kind (never [`SessionKind::Attach`]).
    pub kind: SessionKind,
    /// The game's EXE.
    pub exe: &'a Path,
    /// The game's install root.
    pub install: &'a Path,
    /// The launcher's output folder, in the run folder.
    pub out_dir: &'a Path,
    /// `[live] session_minutes`.
    pub minutes: u32,
}

/// A way to start the game.
pub trait Launcher: Send {
    /// Which launcher this is.
    fn kind(&self) -> LauncherKind;

    /// The program and its arguments for `req`.
    ///
    /// # Errors
    /// The launcher cannot start this kind of session, or a path is not valid UTF-8.
    fn command(&self, req: &LaunchRequest<'_>) -> Result<(PathBuf, Vec<String>), String>;

    /// What must exist before a launch: the program, the self-test script and its
    /// `bin` folder. Each entry is `(ok, detail)`.
    fn ready(&self) -> Vec<(bool, String)>;
}

/// The self-test harness (`selftest.ps1`).
#[derive(Debug, Clone)]
pub struct SelfTestLauncher {
    /// The PowerShell program: `powershell.exe` (Windows PowerShell 5.1).
    pub shell: PathBuf,
    /// The self-test bundle: the folder with `selftest.ps1` and `bin\`.
    pub selftest: PathBuf,
    /// A self-test game ID (`-Game`) or a `.psd1` path (`-GameProfile`).
    pub game_profile: String,
}

impl SelfTestLauncher {
    /// The script.
    #[must_use]
    pub fn script(&self) -> PathBuf {
        self.selftest.join("selftest.ps1")
    }

    /// The bundle's programs (`-BinDir`).
    #[must_use]
    pub fn bin_dir(&self) -> PathBuf {
        self.selftest.join("bin")
    }
}

fn utf8(p: &Path) -> Result<String, String> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{} is not valid UTF-8", p.display()))
}

// Windows PowerShell 5.1 Join-Path cannot resolve verbatim paths.
// Only remove the prefix if Win32 won't reinterpret the components.
pub(crate) fn powershell_path(path: &Path) -> Result<String, String> {
    let original = utf8(path)?;
    let normalized = original.replace('/', "\\");
    let invalid = || format!("unsupported Windows PowerShell path: {original}");
    if normalized.starts_with(r"\\.\") || normalized.starts_with(r"\??\") {
        return Err(invalid());
    }
    let Some(rest) = normalized.strip_prefix(r"\\?\") else {
        return Ok(original);
    };
    let (result, components) = if let Some(unc) = rest.strip_prefix(r"UNC\") {
        if !unc.trim_end_matches('\\').contains('\\') {
            return Err(invalid());
        }
        (format!(r"\\{unc}"), unc)
    } else if matches!(rest.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
        (rest.to_owned(), &rest[3..])
    } else {
        return Err(invalid());
    };
    for part in components.split_terminator('\\') {
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let port = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"));
        if part.is_empty()
            || part.ends_with(['.', ' '])
            || part.contains([':', '?', '*', '"', '<', '>', '|'])
            || part.chars().any(char::is_control)
            || matches!(
                stem.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            )
            || matches!(
                port,
                Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
            )
        {
            return Err(invalid());
        }
    }
    Ok(result)
}

impl Launcher for SelfTestLauncher {
    fn kind(&self) -> LauncherKind {
        LauncherKind::Selftest
    }

    fn command(&self, req: &LaunchRequest<'_>) -> Result<(PathBuf, Vec<String>), String> {
        let mut args: Vec<String> = vec![
            "-NoProfile".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-File".into(),
            powershell_path(&self.script())?,
        ];
        if crate::mission::SELFTEST_GAMES.contains(&self.game_profile.as_str()) {
            args.extend(["-Game".to_owned(), self.game_profile.clone()]);
        } else {
            args.extend([
                "-GameProfile".to_owned(),
                powershell_path(Path::new(&self.game_profile))?,
            ]);
        }
        args.extend([
            "-GameDir".to_owned(),
            powershell_path(req.install)?,
            "-BinDir".to_owned(),
            powershell_path(&self.bin_dir())?,
            "-OutDir".to_owned(),
            powershell_path(req.out_dir)?,
            "-Scenario".to_owned(),
            "record".to_owned(),
            "-RecordMinutes".to_owned(),
            req.minutes.to_string(),
        ]);
        match req.kind {
            SessionKind::Trace => {
                args.extend(["-HarvestSeconds".into(), "0".into(), "-AiSession".into()])
            }
            SessionKind::Watch => args.extend([
                "-HarvestSeconds".into(),
                "0".into(),
                "-AiSession".into(),
                "-WatchOnly".into(),
            ]),
            SessionKind::Harvest => args.extend([
                "-HarvestSeconds".into(),
                HARVEST_SECONDS.to_string(),
                "-HarvestOnly".into(),
            ]),
            SessionKind::Attach => {
                return Err("an attach session launches nothing".into());
            }
        }
        args.extend(["-NoOpen".to_owned(), "-NoTranscribe".to_owned()]);
        Ok((self.shell.clone(), args))
    }

    fn ready(&self) -> Vec<(bool, String)> {
        let script = self.script();
        let bin = self.bin_dir();
        vec![
            (
                script.is_file(),
                format!("the self-test script {}", script.display()),
            ),
            (
                bin.is_dir(),
                format!("the self-test's bin folder {}", bin.display()),
            ),
        ]
    }
}

/// The mission's own launcher program.
#[derive(Debug, Clone)]
pub struct ProgramLauncher {
    /// The program.
    pub program: PathBuf,
}

impl Launcher for ProgramLauncher {
    fn kind(&self) -> LauncherKind {
        LauncherKind::Program
    }

    fn command(&self, req: &LaunchRequest<'_>) -> Result<(PathBuf, Vec<String>), String> {
        if req.kind == SessionKind::Attach {
            return Err("an attach session launches nothing".into());
        }
        Ok((
            self.program.clone(),
            vec![
                "--exe".into(),
                utf8(req.exe)?,
                "--kind".into(),
                req.kind.as_str().into(),
                "--minutes".into(),
                req.minutes.to_string(),
                "--out".into(),
                utf8(req.out_dir)?,
            ],
        ))
    }

    fn ready(&self) -> Vec<(bool, String)> {
        vec![(
            self.program.is_file(),
            format!("the launcher program {}", self.program.display()),
        )]
    }
}

/// The PowerShell the self-test runs in: `%SystemRoot%\System32\WindowsPowerShell\v1.0\
/// powershell.exe` when `SystemRoot` is set, else `powershell.exe` from `PATH`.
#[must_use]
pub fn windows_powershell() -> PathBuf {
    std::env::var_os("SystemRoot").map_or_else(
        || PathBuf::from("powershell.exe"),
        |root| {
            PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        },
    )
}

/// The launcher the mission names: `[live] launcher`, else the self-test.
///
/// # Errors
/// The mission names neither (consent `never` needs none).
pub fn for_mission(mission: &Mission) -> Result<Box<dyn Launcher>, String> {
    if let Some(program) = &mission.live.launcher {
        return Ok(Box::new(ProgramLauncher {
            program: program.clone(),
        }));
    }
    match (&mission.live.selftest, &mission.live.game_profile) {
        (Some(selftest), Some(profile)) => Ok(Box::new(SelfTestLauncher {
            shell: windows_powershell(),
            selftest: selftest.clone(),
            game_profile: profile.clone(),
        })),
        _ => Err(
            "the mission names no way to start the game: set [live] selftest and game_profile, or launcher"
                .into(),
        ),
    }
}

/// Starts `program` with `args` in a process group of its own, stdin closed and its
/// output in `log` (the self-test prints a lot; a full pipe would stall it).
///
/// # Errors
/// The log cannot be created or the program cannot be started.
pub fn spawn(
    program: &Path,
    args: &[String],
    cwd: &Path,
    log: &Path,
    launch_id: &str,
) -> Result<Child, String> {
    spawn_with_boot_canaries(program, args, cwd, log, launch_id, &[])
}

/// Starts `program` like [`spawn`], optionally passing Stage-0 boot canary RVAs via
/// `SLEDGEHAMMER_BOOT_CANARIES` so the self-test harness writes them into `plan.json`.
///
/// # Errors
/// The log cannot be created or the program cannot be started.
pub fn spawn_with_boot_canaries(
    program: &Path,
    args: &[String],
    cwd: &Path,
    log: &Path,
    launch_id: &str,
    boot_canaries: &[u32],
) -> Result<Child, String> {
    let out = File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
    let err = out
        .try_clone()
        .map_err(|e| format!("{}: {e}", log.display()))?;
    let mut command = launch_command(program, args, cwd);
    command.env("SLEDGEHAMMER_AUTOPILOT_LAUNCH", launch_id);
    if !boot_canaries.is_empty() {
        let joined = boot_canaries
            .iter()
            .map(|r| format!("{r:#x}"))
            .collect::<Vec<_>>()
            .join(",");
        command.env("SLEDGEHAMMER_BOOT_CANARIES", joined);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP: a console Ctrl+C for the MCP server does not reach the
        // game's harness; the driver ends it on purpose.
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    command
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))
}

/// The launcher's command line and environment. `PSModulePath` is left out: PowerShell 7
/// puts its own module folders first in it, and a Windows PowerShell 5.1 started with
/// that value (Autopilot run from a PowerShell 7 window, or from CI's `pwsh`) cannot load
/// its own modules, so `selftest.ps1` stops at its first `Import-PowerShellDataFile`.
/// Without the variable each PowerShell builds its own default.
fn launch_command(program: &Path, args: &[String], cwd: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .env_remove("PSModulePath");
    command
}

/// Ends `child` with every process it started ([`crate::runner`]'s tree kill).
pub fn end_tree(child: &mut Child) {
    crate::runner::kill_tree(child);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_launcher_gets_no_powershell_module_path() {
        let command = launch_command(
            Path::new("powershell.exe"),
            &["-NoProfile".into()],
            Path::new("."),
        );
        let envs: Vec<_> = command.get_envs().collect();
        assert!(
            envs.iter()
                .any(|(k, v)| k.to_str() == Some("PSModulePath") && v.is_none()),
            "{envs:?}"
        );
    }

    fn req<'a>(kind: SessionKind, root: &'a Path, out: &'a Path) -> LaunchRequest<'a> {
        LaunchRequest {
            kind,
            exe: root,
            install: root,
            out_dir: out,
            minutes: 20,
        }
    }

    #[test]
    fn selftest_powershell_paths() {
        let launcher = SelfTestLauncher {
            shell: "powershell.exe".into(),
            selftest: r"\\?\C:\Test bundle".into(),
            game_profile: r"\\?\UNC\host\share\例.psd1".into(),
        };
        let root = Path::new(r"\\?\D:\Games\Example");
        let out = Path::new(r"\\?\C:\私用/run/live");
        let (_, args) = launcher
            .command(&req(SessionKind::Watch, root, out))
            .unwrap();
        for pair in [
            ["-File", r"C:\Test bundle\selftest.ps1"],
            ["-BinDir", r"C:\Test bundle\bin"],
            ["-GameProfile", r"\\host\share\例.psd1"],
            ["-GameDir", r"D:\Games\Example"],
            ["-OutDir", r"C:\私用\run\live"],
        ] {
            assert!(args.windows(2).any(|w| w == pair), "{pair:?}");
        }
        for path in [r"C:\Example/path", r"\\host\share\例", "relative/path"] {
            assert_eq!(powershell_path(Path::new(path)).unwrap(), path);
        }
    }

    #[test]
    fn selftest_rejects_ambiguous_powershell_paths() {
        for path in [
            r"\\.\pipe\example",
            r"\\?\GLOBALROOT\Device",
            r"\\?\C:relative",
            r"\\?\UNC\host\",
            r"\\?\C:\dir. ",
            r"\\?\C:\dir.",
            r"\\?\C:\..\other",
            r"\\?\C:\nul.txt",
            r"\\?\C:\COM1",
            r"\\?\UNC\host\share\file:stream",
        ] {
            assert!(powershell_path(Path::new(path)).is_err(), "{path}");
        }
    }

    #[test]
    fn selftest_arguments_by_kind() {
        let l = SelfTestLauncher {
            shell: PathBuf::from("powershell.exe"),
            selftest: PathBuf::from("/st"),
            game_profile: "rdr2".into(),
        };
        let root = Path::new("/game");
        let out = Path::new("/run/live/selftest-1");
        let (_, trace) = l.command(&req(SessionKind::Trace, root, out)).unwrap();
        assert!(trace.windows(2).any(|w| w == ["-Game", "rdr2"]));
        assert!(trace.windows(2).any(|w| w == ["-Scenario", "record"]));
        assert!(trace.windows(2).any(|w| w == ["-RecordMinutes", "20"]));
        assert!(trace.windows(2).any(|w| w == ["-HarvestSeconds", "0"]));
        assert!(trace.contains(&"-AiSession".to_owned()));
        assert!(!trace.contains(&"-WatchOnly".to_owned()));
        let (_, watch) = l.command(&req(SessionKind::Watch, root, out)).unwrap();
        assert!(
            watch.contains(&"-AiSession".to_owned()) && watch.contains(&"-WatchOnly".to_owned())
        );
        let (_, harvest) = l.command(&req(SessionKind::Harvest, root, out)).unwrap();
        assert!(harvest.contains(&"-HarvestOnly".to_owned()));
        assert!(!harvest.contains(&"-AiSession".to_owned()));
        assert!(harvest.windows(2).any(|w| w == ["-HarvestSeconds", "30"]));
        assert!(l.command(&req(SessionKind::Attach, root, out)).is_err());

        let custom = SelfTestLauncher {
            game_profile: "/fw/games/mine.psd1".into(),
            ..l
        };
        let (_, args) = custom.command(&req(SessionKind::Trace, root, out)).unwrap();
        assert!(args
            .windows(2)
            .any(|w| w == ["-GameProfile", "/fw/games/mine.psd1"]));
    }

    #[test]
    fn kinds_round_trip() {
        for k in [
            SessionKind::Trace,
            SessionKind::Watch,
            SessionKind::Harvest,
            SessionKind::Attach,
        ] {
            assert_eq!(SessionKind::parse(k.as_str()), Ok(k));
        }
        assert!(SessionKind::parse("online").is_err());
        assert!(!SessionKind::Harvest.has_link());
    }
}
