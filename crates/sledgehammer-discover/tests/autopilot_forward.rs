//! `sledgehammer-discover autopilot ...` runs `sledgehammer-autopilot` from its own
//! folder with the same arguments and exit code.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A copy of the discover binary in `dir`, without an autopilot next to it.
fn lone_discover(dir: &Path) -> PathBuf {
    let exe = dir.join(format!(
        "sledgehammer-discover{}",
        std::env::consts::EXE_SUFFIX
    ));
    std::fs::copy(env!("CARGO_BIN_EXE_sledgehammer-discover"), &exe).unwrap();
    exe
}

// One test, so no other thread of this process starts a program while a freshly
// written one is about to run.
#[test]
fn autopilot_is_forwarded_or_missing_with_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let exe = lone_discover(dir.path());

    let out = Command::new(&exe)
        .args(["autopilot", "status"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sledgehammer-autopilot"), "{err}");
    assert!(
        err.contains("cargo build -p sledgehammer-autopilot"),
        "{err}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake = dir.path().join("sledgehammer-autopilot");
        let seen = dir.path().join("seen.txt");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 2\n",
                seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = Command::new(&exe)
            .args(["autopilot", "run", "--mission", "a b.toml"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            "run\n--mission\na b.toml\n"
        );
        let out = Command::new(&exe)
            .args(["game", "Game Folder", "--exe", "bin/Game.exe"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            "game\nGame Folder\n--exe\nbin/Game.exe\n"
        );
    }
}
