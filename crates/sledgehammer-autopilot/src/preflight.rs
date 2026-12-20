//! The session driver's preflight ([`crate::live_session`]): the checks that run just
//! before every launch or attach, after the owner's consent. Any refusal ends the start,
//! with reasons the model can read; every finding is journaled under step `preflight`.
//!
//! * The fence's live verdict from `recon.json`: a refused verdict stays refused.
//! * The install check again, now: an anti-cheat or store file that appeared since recon
//!   refuses, and so does a Store install path or a check that could not finish.
//! * The gate's online launch flags against the launcher's command line.
//! * The launch conditions, carried into the session record.
//! * What the launcher needs: the self-test script and its `bin` folder, or the program.
//! * One copy at a time: no process with the EXE's file name may run before a launch, and
//!   exactly one must run to attach. The process list is a trait ([`ProcessList`]): on
//!   Windows it reads `tasklist /FO CSV /NH`, elsewhere `/proc`; tests give a fake one.
//! * Free disk space for the save backup, on the run folder's drive.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fence::LaunchCondition;
use crate::launch::SessionKind;
use crate::recon::{scan_install, ReconReport};

/// Room kept free on the run folder's drive beyond the backup itself: 256 MiB.
pub const BACKUP_HEADROOM_BYTES: u64 = 256 * 1024 * 1024;

/// One preflight finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Which check: `live_verdict`, `install`, `online_flags`, `launch_conditions`,
    /// `launcher`, `single_instance` or `disk_space`.
    pub check: String,
    /// Passed.
    pub ok: bool,
    /// What it found, in words.
    pub detail: String,
}

impl Finding {
    fn new(check: &str, ok: bool, detail: impl Into<String>) -> Self {
        Self {
            check: check.to_owned(),
            ok,
            detail: detail.into(),
        }
    }
}

/// The running processes, by image file name.
pub trait ProcessList: Send {
    /// The IDs of running processes whose image file name is `exe_name` (any case).
    ///
    /// # Errors
    /// The process list cannot be read. The driver refuses to launch then.
    fn find(&self, exe_name: &str) -> Result<Vec<u32>, String>;
}

/// The system's process list.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcesses;

impl ProcessList for SystemProcesses {
    #[cfg(windows)]
    fn find(&self, exe_name: &str) -> Result<Vec<u32>, String> {
        windows_tasklist(exe_name)
    }

    #[cfg(not(windows))]
    fn find(&self, exe_name: &str) -> Result<Vec<u32>, String> {
        proc_find(Path::new("/proc"), exe_name)
    }
}

/// `tasklist /FO CSV /NH /FI "IMAGENAME eq <name>"`, parsed by [`parse_tasklist_csv`].
/// Windows only: the one part of the process list not built or tested on Linux.
#[cfg(windows)]
fn windows_tasklist(exe_name: &str) -> Result<Vec<u32>, String> {
    use std::process::{Command, Stdio};
    let program = std::env::var_os("SystemRoot").map_or_else(
        || std::path::PathBuf::from("tasklist.exe"),
        |root| {
            std::path::PathBuf::from(root)
                .join("System32")
                .join("tasklist.exe")
        },
    );
    let out = Command::new(&program)
        .args([
            "/FO",
            "CSV",
            "/NH",
            "/FI",
            &format!("IMAGENAME eq {exe_name}"),
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| {
            format!(
                "the process list cannot be read ({}): {e}",
                program.display()
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "the process list cannot be read: tasklist exited with {}",
            out.status
        ));
    }
    Ok(parse_tasklist_csv(
        &String::from_utf8_lossy(&out.stdout),
        exe_name,
    ))
}

/// The process IDs in `tasklist /FO CSV /NH` output whose image name is `exe_name` (any
/// case). Lines of another shape (the localized "no tasks" line) are skipped.
#[must_use]
pub fn parse_tasklist_csv(text: &str, exe_name: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields = csv_fields(line.trim());
        if let (Some(name), Some(pid)) = (fields.first(), fields.get(1)) {
            if name.eq_ignore_ascii_case(exe_name) {
                if let Ok(pid) = pid.trim().parse::<u32>() {
                    out.push(pid);
                }
            }
        }
    }
    out
}

/// The fields of one CSV line with `"` quoting (`""` inside a field is one quote).
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(std::mem::take(&mut field)),
            (c, _) => field.push(c),
        }
    }
    fields.push(field);
    fields
}

/// Processes under `proc` (`/proc`) whose executable's file name is `exe_name` (any
/// case): `exe`'s link target, else the first argument of `cmdline`.
///
/// # Errors
/// `proc` cannot be listed.
pub fn proc_find(proc: &Path, exe_name: &str) -> Result<Vec<u32>, String> {
    let entries =
        std::fs::read_dir(proc).map_err(|e| format!("the process list cannot be read: {e}"))?;
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        let name = std::fs::read_link(dir.join("exe"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .or_else(|| {
                let cmdline = std::fs::read(dir.join("cmdline")).ok()?;
                let first = cmdline.split(|&b| b == 0).next()?;
                let first = String::from_utf8_lossy(first).into_owned();
                first.rsplit(['/', '\\']).next().map(str::to_owned)
            });
        if name.is_some_and(|n| n.eq_ignore_ascii_case(exe_name)) {
            out.push(pid);
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// What the preflight checks.
#[derive(Clone, Copy)]
pub struct PreflightInput<'a> {
    /// The run's recon report.
    pub recon: &'a ReconReport,
    /// The game's install root.
    pub install: &'a Path,
    /// The game's EXE.
    pub exe: &'a Path,
    /// The EXE's file name.
    pub exe_name: &'a str,
    /// The session's kind.
    pub kind: SessionKind,
    /// The launcher's command line (program first), empty for an attach.
    pub command: &'a [String],
    /// What the launcher needs, `(ok, detail)` each.
    pub launcher_ready: &'a [(bool, String)],
    /// The process list.
    pub processes: &'a dyn ProcessList,
    /// Bytes the save backup will copy, when it runs.
    pub backup_bytes: Option<u64>,
    /// Free bytes on the run folder's drive.
    pub free_bytes: Option<u64>,
}

/// Runs every check, in order. The launch may go ahead only when every finding is ok.
#[must_use]
pub fn run(input: &PreflightInput<'_>) -> Vec<Finding> {
    run_with_pid(input).0
}

/// Keep the identity from the same process snapshot that passed preflight.
pub(crate) fn run_with_pid(input: &PreflightInput<'_>) -> (Vec<Finding>, Option<u32>) {
    let mut out = Vec::new();
    let recon = input.recon;
    out.push(match recon.live.refused_because() {
        None => Finding::new(
            "live_verdict",
            true,
            "the fence's live verdict allows live play",
        ),
        Some(why) => Finding::new(
            "live_verdict",
            false,
            format!("the fence's live verdict refuses live play: {why}"),
        ),
    });

    out.push(match scan_install(input.install, input.exe) {
        Err(e) => Finding::new(
            "install",
            false,
            format!("the install check cannot run: {e}"),
        ),
        Ok(now) => {
            let mut problems = Vec::new();
            let new_files = |now: &[String], then: &[String]| -> Vec<String> {
                now.iter().filter(|f| !then.contains(f)).cloned().collect()
            };
            let ac_new = new_files(&now.anti_cheat, &recon.install.anti_cheat);
            if !now.anti_cheat.is_empty() {
                problems.push(format!(
                    "anti-cheat files in the install folder: {}{}",
                    now.anti_cheat.join(", "),
                    if ac_new.is_empty() {
                        String::new()
                    } else {
                        format!(" (new since recon: {})", ac_new.join(", "))
                    }
                ));
            }
            if !now.store_markers.is_empty() {
                problems.push(format!(
                    "Microsoft Store / GDK files in the install folder: {}",
                    now.store_markers.join(", ")
                ));
            }
            if now.store_path {
                problems.push("the EXE sits in a Store or Xbox app install folder".to_owned());
            }
            if now.truncated {
                problems.push("the install folder is too large to check".to_owned());
            }
            if problems.is_empty() {
                Finding::new(
                    "install",
                    true,
                    format!(
                        "checked {} entries again: no anti-cheat or store files",
                        now.entries
                    ),
                )
            } else {
                Finding::new("install", false, problems.join("; "))
            }
        }
    });

    let online: Vec<&String> = input
        .command
        .iter()
        .filter(|a| sledgehammer_gate::is_online_launch_flag(a, &[]))
        .collect();
    out.push(if online.is_empty() {
        Finding::new(
            "online_flags",
            true,
            if input.command.is_empty() {
                "nothing is launched".to_owned()
            } else {
                "no online launch flag on the launcher's command line".to_owned()
            },
        )
    } else {
        Finding::new(
            "online_flags",
            false,
            format!(
                "online launch flags on the launcher's command line: {}",
                online
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    });

    out.push(Finding::new(
        "launch_conditions",
        true,
        format!(
            "carried into the session: {}",
            conditions_text(&recon.live.conditions)
        ),
    ));

    let missing: Vec<&str> = input
        .launcher_ready
        .iter()
        .filter(|(ok, _)| !ok)
        .map(|(_, d)| d.as_str())
        .collect();
    out.push(if input.kind == SessionKind::Attach {
        Finding::new("launcher", true, "attach: nothing is launched")
    } else if missing.is_empty() {
        Finding::new("launcher", true, "the launcher is in place")
    } else {
        Finding::new(
            "launcher",
            false,
            format!("missing: {}", missing.join(", ")),
        )
    });

    let processes = input.processes.find(input.exe_name);
    let attach_pid = match processes.as_deref() {
        Ok([pid]) if input.kind == SessionKind::Attach => Some(*pid),
        _ => None,
    };
    out.push(match processes {
        Err(e) => Finding::new("single_instance", false, e),
        Ok(pids) if input.kind == SessionKind::Attach => match pids.len() {
            1 => Finding::new(
                "single_instance",
                true,
                format!("one copy of {} runs (pid {})", input.exe_name, pids[0]),
            ),
            0 => Finding::new(
                "single_instance",
                false,
                format!(
                    "no copy of {} runs: attach needs the owner's running game",
                    input.exe_name
                ),
            ),
            n => Finding::new(
                "single_instance",
                false,
                format!(
                    "{n} copies of {} run: attach needs exactly one",
                    input.exe_name
                ),
            ),
        },
        Ok(pids) if pids.is_empty() => Finding::new(
            "single_instance",
            true,
            format!("no copy of {} runs", input.exe_name),
        ),
        Ok(pids) => Finding::new(
            "single_instance",
            false,
            format!(
                "{} already runs (pid {}): close it first; nothing launches while a copy runs",
                input.exe_name,
                pids.iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    });

    out.push(match (input.backup_bytes, input.free_bytes) {
        (None, _) => Finding::new("disk_space", true, "no save backup runs"),
        (Some(need), _) if need > crate::saves::MAX_BACKUP_BYTES => Finding::new(
            "disk_space",
            false,
            format!(
                "the save folders hold {} MiB, over the {} MiB cap of a save backup: back them up yourself and set save_backup = false, or name fewer folders",
                need.div_ceil(1 << 20),
                crate::saves::MAX_BACKUP_BYTES >> 20
            ),
        ),
        (Some(need), Some(free)) if free >= need.saturating_add(BACKUP_HEADROOM_BYTES) => {
            Finding::new(
                "disk_space",
                true,
                format!(
                    "{} MiB free for a {} MiB save backup",
                    free >> 20,
                    need.div_ceil(1 << 20)
                ),
            )
        }
        (Some(need), Some(free)) => Finding::new(
            "disk_space",
            false,
            format!(
                "{} MiB free on the run folder's drive; the save backup needs {} MiB and {} MiB to spare",
                free >> 20,
                need.div_ceil(1 << 20),
                BACKUP_HEADROOM_BYTES >> 20
            ),
        ),
        (Some(_), None) => Finding::new(
            "disk_space",
            false,
            "the free space on the run folder's drive cannot be read",
        ),
    });
    (out, attach_pid)
}

/// The conditions in words, for notes.
#[must_use]
pub fn conditions_text(conditions: &[LaunchCondition]) -> String {
    if conditions.is_empty() {
        return "none".to_owned();
    }
    conditions
        .iter()
        .map(|c| match serde_json::to_value(c) {
            Ok(serde_json::Value::String(s)) => s,
            _ => "unknown".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The refusals among `findings`, in one line each, or `None` when every check passed.
#[must_use]
pub fn refusals(findings: &[Finding]) -> Option<String> {
    let bad: Vec<String> = findings
        .iter()
        .filter(|f| !f.ok)
        .map(|f| format!("{}: {}", f.check, f.detail))
        .collect();
    (!bad.is_empty()).then(|| bad.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasklist_lines_are_read_by_name() {
        let text = "\"RDR2.exe\",\"4242\",\"Console\",\"1\",\"2,345,678 K\"\r\n\
                    \"rdr2.EXE\",\"77\",\"Console\",\"1\",\"1 K\"\r\n\
                    \"PlayRDR2.exe\",\"12\",\"Console\",\"1\",\"9 K\"\r\n";
        assert_eq!(parse_tasklist_csv(text, "RDR2.exe"), vec![4242, 77]);
        let none = "INFO: No tasks are running which match the specified criteria.\r\n";
        assert!(parse_tasklist_csv(none, "RDR2.exe").is_empty());
        assert_eq!(
            csv_fields("\"a \"\"b\"\"\",\"1,2\""),
            vec!["a \"b\"".to_owned(), "1,2".to_owned()]
        );
    }

    #[test]
    fn proc_list_finds_this_test_by_name() {
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap();
        if Path::new("/proc/self/exe").exists() {
            let pids = proc_find(Path::new("/proc"), name).unwrap();
            assert!(pids.contains(&std::process::id()), "{pids:?}");
        }
    }
}
