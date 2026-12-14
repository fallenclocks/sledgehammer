//! Offline, cross-platform integration tests for `sledgehammer_discover::toolchain`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};
use sledgehammer_discover::toolchain::{
    install_with_manifest_and_env, resolve_with_env, status_with_env, verify_with_manifest,
    ArchiveSpec, InstallOptions, InstalledManifest, ToolchainManifest, ToolchainSource,
    GHIDRA_HOME_ENV, JAVA_HOME_ENV, REQUIRED_JAVA_MAJOR, TOOLCHAIN_MANIFEST_SCHEMA, TOOLS_DIR_ENV,
};

fn find_python() -> (&'static str, &'static [&'static str]) {
    let candidates: &[(&str, &[&str])] = if cfg!(windows) {
        &[("python", &[]), ("py", &["-3"]), ("python3", &[])]
    } else {
        &[("python3", &[]), ("python", &[])]
    };
    for &(prog, prefix) in candidates {
        let ok = Command::new(prog)
            .args(prefix)
            .args(["-c", "import sys, zipfile, tarfile; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)"])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return (prog, prefix);
        }
    }
    panic!("Python 3 with zipfile and tarfile is required for toolchain tests");
}

fn sha256_and_size(path: &Path) -> (String, u64) {
    let bytes = fs::read(path).expect("read archive");
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (digest, bytes.len() as u64)
}

fn create_zip(path: &Path, entries: &[(&str, &[u8], u32)]) {
    let (prog, prefix) = find_python();
    let specs: Vec<Value> = entries
        .iter()
        .map(|(name, data, mode)| {
            serde_json::json!({
                "name": name,
                "data": String::from_utf8_lossy(data),
                "mode": mode,
            })
        })
        .collect();
    let spec_json = serde_json::to_string(&specs).unwrap();
    let script = r#"import json, sys, zipfile
out_path, spec_json = sys.argv[1:3]
specs = json.loads(spec_json)
with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for item in specs:
        zi = zipfile.ZipInfo(item["name"])
        if item["mode"]:
            zi.external_attr = (item["mode"] & 0xFFFF) << 16
        zf.writestr(zi, item["data"].encode("utf-8"))
"#;
    let out = Command::new(prog)
        .args(prefix)
        .args(["-c", script])
        .arg(path)
        .arg(spec_json)
        .output()
        .expect("run python zip creator");
    assert!(
        out.status.success(),
        "zip creator failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn create_tar_gz(path: &Path, entries: &[(&str, &str, &[u8], &str, u32)]) {
    let (prog, prefix) = find_python();
    let specs: Vec<Value> = entries
        .iter()
        .map(|(kind, name, data, linkname, mode)| {
            serde_json::json!({
                "kind": kind,
                "name": name,
                "data": String::from_utf8_lossy(data),
                "linkname": linkname,
                "mode": mode,
            })
        })
        .collect();
    let spec_json = serde_json::to_string(&specs).unwrap();
    let script = r#"import io, json, sys, tarfile
out_path, spec_json = sys.argv[1:3]
specs = json.loads(spec_json)
with tarfile.open(out_path, "w:gz") as tf:
    for item in specs:
        ti = tarfile.TarInfo(item["name"])
        kind = item["kind"]
        if kind == "dir":
            ti.type = tarfile.DIRTYPE
            ti.mode = item["mode"] or 0o755
            tf.addfile(ti)
        elif kind == "sym":
            ti.type = tarfile.SYMTYPE
            ti.linkname = item["linkname"]
            tf.addfile(ti)
        elif kind == "lnk":
            ti.type = tarfile.LNKTYPE
            ti.linkname = item["linkname"]
            tf.addfile(ti)
        else:
            payload = item["data"].encode("utf-8")
            ti.type = tarfile.REGTYPE
            ti.size = len(payload)
            ti.mode = item["mode"] or 0o644
            tf.addfile(ti, io.BytesIO(payload))
"#;
    let out = Command::new(prog)
        .args(prefix)
        .args(["-c", script])
        .arg(path)
        .arg(spec_json)
        .output()
        .expect("run python tar.gz creator");
    assert!(
        out.status.success(),
        "tar.gz creator failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_synthetic_fixtures(source_dir: &Path, jdk_as_tar_gz: bool) -> ToolchainManifest {
    let ghidra_file = "ghidra-test.zip";
    let ghidra_path = source_dir.join(ghidra_file);
    create_zip(
        &ghidra_path,
        &[
            (
                "ghidra_12.2_PUBLIC/support/analyzeHeadless.bat",
                b"@echo off\r\necho headless\r\n",
                0o100_644,
            ),
            (
                "ghidra_12.2_PUBLIC/support/analyzeHeadless",
                b"#!/bin/sh\necho headless\n",
                0o100_755,
            ),
            (
                "ghidra_12.2_PUBLIC/Ghidra/application.properties",
                b"application.version=12.2\n",
                0o100_644,
            ),
        ],
    );
    let (g_sha, g_size) = sha256_and_size(&ghidra_path);

    let (jdk_file, j_sha, j_size) = if jdk_as_tar_gz {
        let name = "jdk-test.tar.gz";
        let path = source_dir.join(name);
        create_tar_gz(
            &path,
            &[
                ("dir", "./jdk-25.0.5.1+2", b"", "", 0o755),
                (
                    "file",
                    "./jdk-25.0.5.1+2/bin/java.exe",
                    b"stub-java-exe\n",
                    "",
                    0o755,
                ),
                (
                    "file",
                    "./jdk-25.0.5.1+2/bin/java",
                    b"#!/bin/sh\necho 'openjdk version \"25.0.5.1\" 2026-10-20' >&2\n",
                    "",
                    0o755,
                ),
                (
                    "file",
                    "./jdk-25.0.5.1+2/release",
                    b"JAVA_VERSION=\"25.0.5.1\"\n",
                    "",
                    0o644,
                ),
            ],
        );
        let (sha, size) = sha256_and_size(&path);
        (name, sha, size)
    } else {
        let name = "jdk-test.zip";
        let path = source_dir.join(name);
        create_zip(
            &path,
            &[
                ("jdk-25.0.5.1+2/bin/java.exe", b"stub-java-exe\n", 0o100_755),
                (
                    "jdk-25.0.5.1+2/bin/java",
                    b"#!/bin/sh\necho 'openjdk version \"25.0.5.1\" 2026-10-20' >&2\n",
                    0o100_755,
                ),
                (
                    "jdk-25.0.5.1+2/release",
                    b"JAVA_VERSION=\"25.0.5.1\"\n",
                    0o100_644,
                ),
            ],
        );
        let (sha, size) = sha256_and_size(&path);
        (name, sha, size)
    };

    ToolchainManifest {
        ghidra: ArchiveSpec {
            version: "12.2".into(),
            filename: ghidra_file.into(),
            url: "https://example.invalid/ghidra-test.zip".into(),
            sha256: g_sha,
            size_bytes: g_size,
        },
        jdk: ArchiveSpec {
            version: "25.0.5.1+2".into(),
            filename: jdk_file.into(),
            url: format!("https://example.invalid/{jdk_file}"),
            sha256: j_sha,
            size_bytes: j_size,
        },
        required_java_major: REQUIRED_JAVA_MAJOR,
    }
}

fn assert_no_staging_leftovers(tools_dir: &Path) {
    if !tools_dir.exists() {
        return;
    }
    for entry in fs::read_dir(tools_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".staging-"),
            "leftover temporary entry in {}: {name}",
            tools_dir.display()
        );
    }
}

fn run_cli(args: &[&str], env_overrides: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"));
    cmd.args(args);
    for key in [TOOLS_DIR_ENV, GHIDRA_HOME_ENV, JAVA_HOME_ENV] {
        cmd.env_remove(key);
    }
    for &(k, v) in env_overrides {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run sledgehammer-discover");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn happy_path_install_idempotency_and_resolve_with_zip_and_tar_gz() {
    for jdk_as_tar_gz in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("archives");
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&src_dir).unwrap();

        let manifest = build_synthetic_fixtures(&src_dir, jdk_as_tar_gz);
        let env = BTreeMap::new();
        let opts = InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir.clone()),
            force: false,
        };

        let first = install_with_manifest_and_env(&manifest, &opts, &env).unwrap();
        assert!(!first.already_installed);
        assert_eq!(first.ghidra_version, "12.2");
        assert_eq!(first.jdk_version, "25.0.5.1+2");
        assert!(first.analyze_headless.is_file());
        assert!(first.java_bin.is_file());
        assert!(first.manifest_path.is_file());
        assert_no_staging_leftovers(&tools_dir);

        let disk_manifest: InstalledManifest =
            serde_json::from_slice(&fs::read(&first.manifest_path).unwrap()).unwrap();
        assert_eq!(disk_manifest.schema, TOOLCHAIN_MANIFEST_SCHEMA);
        assert_eq!(disk_manifest.ghidra.sha256, manifest.ghidra.sha256);
        assert_eq!(disk_manifest.jdk.sha256, manifest.jdk.sha256);

        let resolved = resolve_with_env(Some(&tools_dir), &env).unwrap();
        assert_eq!(resolved.ghidra_source, ToolchainSource::Managed);
        assert_eq!(resolved.java_source, ToolchainSource::Managed);
        assert_eq!(
            resolved.ghidra_home.as_deref(),
            Some(first.ghidra_home.as_path())
        );
        assert_eq!(
            resolved.analyze_headless.as_deref(),
            Some(first.analyze_headless.as_path())
        );
        assert_eq!(
            resolved.java_home.as_deref(),
            Some(first.java_home.as_path())
        );
        assert_eq!(resolved.java_bin.as_deref(), Some(first.java_bin.as_path()));
        assert_eq!(resolved.ghidra_version.as_deref(), Some("12.2"));
        assert_eq!(resolved.jdk_version.as_deref(), Some("25.0.5.1+2"));
        assert!(resolved.is_ready());

        // Remove source archives so idempotent second install proves zero archive access needed.
        fs::remove_dir_all(&src_dir).unwrap();
        let idempotent_opts = InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: None,
            force: false,
        };
        let second = install_with_manifest_and_env(&manifest, &idempotent_opts, &env).unwrap();
        assert!(second.already_installed);
        assert_eq!(second.analyze_headless, first.analyze_headless);

        // With --force and restored source_dir, it re-installs cleanly.
        fs::create_dir_all(&src_dir).unwrap();
        let rebuilt = build_synthetic_fixtures(&src_dir, jdk_as_tar_gz);
        let forced = install_with_manifest_and_env(
            &rebuilt,
            &InstallOptions {
                tools_dir: Some(tools_dir.clone()),
                source_dir: Some(src_dir.clone()),
                force: true,
            },
            &env,
        )
        .unwrap();
        assert!(!forced.already_installed);
        assert_no_staging_leftovers(&tools_dir);

        if cfg!(unix) {
            let report = verify_with_manifest(Some(&tools_dir), &env, Some(&rebuilt)).unwrap();
            assert!(report.valid, "issues: {:?}", report.issues);
            assert_eq!(report.java_major, Some(25));
        }
    }
}

#[test]
fn corrupted_sha256_or_size_fails_closed_and_cleans_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("archives");
    let tools_dir = tmp.path().join("tools");
    fs::create_dir_all(&src_dir).unwrap();

    let mut manifest = build_synthetic_fixtures(&src_dir, false);
    manifest.ghidra.sha256 = "0".repeat(64);

    let err = install_with_manifest_and_env(
        &manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir.clone()),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(err.contains("SHA-256 mismatch"), "{err}");
    assert!(!tools_dir.join("manifest.json").exists());
    assert!(!tools_dir.join("ghidra").exists());
    assert!(!tools_dir.join("jdk").exists());
    assert_no_staging_leftovers(&tools_dir);

    // Also test size mismatch (caught before hashing/extraction).
    let mut size_manifest = build_synthetic_fixtures(&src_dir, false);
    size_manifest.jdk.size_bytes += 1;
    let err = install_with_manifest_and_env(
        &size_manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(err.contains("size mismatch"), "{err}");
    assert!(!tools_dir.join("manifest.json").exists());
    assert!(!tools_dir.join("ghidra").exists());
    assert!(!tools_dir.join("jdk").exists());
    assert_no_staging_leftovers(&tools_dir);
}

#[test]
fn zip_slip_and_tar_slip_attacks_fail_closed_before_writing_outside() {
    for evil_name in [
        "../escaped.txt",
        "ghidra_12.2_PUBLIC/../../escaped.txt",
        "/escaped.txt",
        "C:\\escaped.txt",
        "\\\\server\\share\\escaped.txt",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("archives");
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&src_dir).unwrap();

        let mut manifest = build_synthetic_fixtures(&src_dir, false);
        let evil_zip = src_dir.join("ghidra-test.zip");
        create_zip(
            &evil_zip,
            &[
                (
                    "ghidra_12.2_PUBLIC/support/analyzeHeadless.bat",
                    b"@echo off\r\n",
                    0o100_644,
                ),
                (
                    "ghidra_12.2_PUBLIC/support/analyzeHeadless",
                    b"#!/bin/sh\n",
                    0o100_755,
                ),
                (evil_name, b"owned", 0o100_644),
            ],
        );
        let (sha, size) = sha256_and_size(&evil_zip);
        manifest.ghidra.sha256 = sha;
        manifest.ghidra.size_bytes = size;

        let err = install_with_manifest_and_env(
            &manifest,
            &InstallOptions {
                tools_dir: Some(tools_dir.clone()),
                source_dir: Some(src_dir.clone()),
                force: false,
            },
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("safe archive extraction failed"),
            "case {evil_name}: {err}"
        );
        assert!(!tmp.path().join("escaped.txt").exists());
        assert!(!tools_dir.join("escaped.txt").exists());
        assert!(!tools_dir.join("manifest.json").exists());
        assert!(!tools_dir.join("ghidra").exists());
        assert_no_staging_leftovers(&tools_dir);
    }

    // Also test Tar-Slip with an escaping symlink inside a .tar.gz.
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("archives");
    let tools_dir = tmp.path().join("tools");
    fs::create_dir_all(&src_dir).unwrap();
    let mut manifest = build_synthetic_fixtures(&src_dir, true);
    let evil_tar = src_dir.join("jdk-test.tar.gz");
    create_tar_gz(
        &evil_tar,
        &[
            ("dir", "jdk-25.0.5.1+2", b"", "", 0o755),
            ("file", "jdk-25.0.5.1+2/bin/java.exe", b"x", "", 0o755),
            ("file", "jdk-25.0.5.1+2/bin/java", b"x", "", 0o755),
            (
                "sym",
                "jdk-25.0.5.1+2/escape",
                b"",
                "../../../outside",
                0o777,
            ),
        ],
    );
    let (sha, size) = sha256_and_size(&evil_tar);
    manifest.jdk.sha256 = sha;
    manifest.jdk.size_bytes = size;

    let err = install_with_manifest_and_env(
        &manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir.clone()),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(err.contains("safe archive extraction failed"), "{err}");
    assert!(!tools_dir.join("manifest.json").exists());
    assert!(!tools_dir.join("ghidra").exists());
    assert!(!tools_dir.join("jdk").exists());
    assert_no_staging_leftovers(&tools_dir);

    // B4 regression: nested symlink chain (top/a/b/c -> ../.., then top/a/b/c/escape -> ../../outside)
    // must fail closed without creating any symlink or traversing outside the extraction root.
    let mut nested_manifest = build_synthetic_fixtures(&src_dir, true);
    let nested_tar = src_dir.join("jdk-test.tar.gz");
    create_tar_gz(
        &nested_tar,
        &[
            ("dir", "jdk-25.0.5.1+2", b"", "", 0o755),
            ("dir", "jdk-25.0.5.1+2/a", b"", "", 0o755),
            ("dir", "jdk-25.0.5.1+2/a/b", b"", "", 0o755),
            ("file", "jdk-25.0.5.1+2/bin/java.exe", b"x", "", 0o755),
            ("file", "jdk-25.0.5.1+2/bin/java", b"x", "", 0o755),
            ("sym", "jdk-25.0.5.1+2/a/b/c", b"", "../..", 0o777),
            (
                "sym",
                "jdk-25.0.5.1+2/a/b/c/escape",
                b"",
                "../../outside",
                0o777,
            ),
        ],
    );
    let (sha, size) = sha256_and_size(&nested_tar);
    nested_manifest.jdk.sha256 = sha;
    nested_manifest.jdk.size_bytes = size;

    let err = install_with_manifest_and_env(
        &nested_manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(
        err.contains("safe archive extraction failed") && err.contains("symlink"),
        "{err}"
    );
    assert!(!tmp.path().join("outside").exists());
    assert!(!tools_dir.join("outside").exists());
    assert!(!tools_dir.join("manifest.json").exists());
    assert!(!tools_dir.join("ghidra").exists());
    assert!(!tools_dir.join("jdk").exists());
    assert_no_staging_leftovers(&tools_dir);
}

#[test]
fn missing_required_entrypoint_fails_closed_without_partial_install() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("archives");
    let tools_dir = tmp.path().join("tools");
    fs::create_dir_all(&src_dir).unwrap();

    let mut manifest = build_synthetic_fixtures(&src_dir, false);
    let incomplete_ghidra = src_dir.join("ghidra-test.zip");
    create_zip(
        &incomplete_ghidra,
        &[(
            "ghidra_12.2_PUBLIC/Ghidra/application.properties",
            b"application.version=12.2\n",
            0o100_644,
        )],
    );
    let (sha, size) = sha256_and_size(&incomplete_ghidra);
    manifest.ghidra.sha256 = sha;
    manifest.ghidra.size_bytes = size;

    let err = install_with_manifest_and_env(
        &manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir.clone()),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(err.contains("missing required entrypoint"), "{err}");
    assert!(!tools_dir.join("manifest.json").exists());
    assert!(!tools_dir.join("ghidra").exists());
    assert!(!tools_dir.join("jdk").exists());
    assert_no_staging_leftovers(&tools_dir);

    // Valid Ghidra + JDK missing bin/java(.exe) must also leave zero partial Ghidra install.
    let mut jdk_missing_manifest = build_synthetic_fixtures(&src_dir, false);
    let incomplete_jdk = src_dir.join("jdk-test.zip");
    create_zip(
        &incomplete_jdk,
        &[(
            "jdk-25.0.5.1+2/release",
            b"JAVA_VERSION=\"25.0.5.1\"\n",
            0o100_644,
        )],
    );
    let (sha, size) = sha256_and_size(&incomplete_jdk);
    jdk_missing_manifest.jdk.sha256 = sha;
    jdk_missing_manifest.jdk.size_bytes = size;

    let err = install_with_manifest_and_env(
        &jdk_missing_manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(err.contains("missing required entrypoint"), "{err}");
    assert!(!tools_dir.join("manifest.json").exists());
    assert!(!tools_dir.join("ghidra").exists());
    assert!(!tools_dir.join("jdk").exists());
    assert_no_staging_leftovers(&tools_dir);
}

#[test]
fn env_overrides_take_precedence_over_managed_install() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("archives");
    let tools_dir = tmp.path().join("tools");
    fs::create_dir_all(&src_dir).unwrap();

    let manifest = build_synthetic_fixtures(&src_dir, false);
    let installed = install_with_manifest_and_env(
        &manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap();

    let custom_ghidra = tmp.path().join("override-ghidra");
    let custom_jdk = tmp.path().join("override-jdk");
    fs::create_dir_all(custom_ghidra.join("support")).unwrap();
    fs::create_dir_all(custom_jdk.join("bin")).unwrap();
    fs::write(
        custom_ghidra.join("support/analyzeHeadless.bat"),
        b"@echo off\r\n",
    )
    .unwrap();
    fs::write(
        custom_ghidra.join("support/analyzeHeadless"),
        b"#!/bin/sh\n",
    )
    .unwrap();
    fs::write(custom_jdk.join("bin/java.exe"), b"override\n").unwrap();
    fs::write(custom_jdk.join("bin/java"), b"#!/bin/sh\n").unwrap();

    // Independent Ghidra override only.
    let mut env = BTreeMap::new();
    env.insert(
        GHIDRA_HOME_ENV.into(),
        custom_ghidra.to_string_lossy().into_owned(),
    );
    let partial_override = resolve_with_env(Some(&tools_dir), &env).unwrap();
    assert_eq!(partial_override.ghidra_source, ToolchainSource::EnvOverride);
    assert_eq!(partial_override.java_source, ToolchainSource::Managed);
    assert_eq!(
        partial_override.ghidra_home.as_deref(),
        Some(custom_ghidra.as_path())
    );
    assert_eq!(
        partial_override.java_home.as_deref(),
        Some(installed.java_home.as_path())
    );

    // Both overridden.
    env.insert(
        JAVA_HOME_ENV.into(),
        custom_jdk.to_string_lossy().into_owned(),
    );
    let both_override = resolve_with_env(Some(&tools_dir), &env).unwrap();
    assert_eq!(both_override.ghidra_source, ToolchainSource::EnvOverride);
    assert_eq!(both_override.java_source, ToolchainSource::EnvOverride);
    assert_eq!(
        both_override.ghidra_home.as_deref(),
        Some(custom_ghidra.as_path())
    );
    assert_eq!(
        both_override.java_home.as_deref(),
        Some(custom_jdk.as_path())
    );
    assert!(both_override.is_ready());

    // End-to-end CLI status picks up the child env overrides cleanly.
    let (code, stdout, stderr) = run_cli(
        &[
            "toolchain",
            "status",
            "--tools-dir",
            tools_dir.to_str().unwrap(),
            "--json",
        ],
        &[
            (GHIDRA_HOME_ENV, custom_ghidra.to_str().unwrap()),
            (JAVA_HOME_ENV, custom_jdk.to_str().unwrap()),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["installed"], true);
    assert_eq!(json["managed_installed"], false);
    assert_eq!(json["ghidra_source"], "env_override");
    assert_eq!(json["java_source"], "env_override");
    assert_eq!(
        PathBuf::from(json["ghidra_home"].as_str().unwrap()),
        custom_ghidra
    );
    assert_eq!(
        PathBuf::from(json["java_home"].as_str().unwrap()),
        custom_jdk
    );
}

#[test]
fn status_on_empty_tools_dir_is_read_only_and_reports_not_installed() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_tools = tmp.path().join("never-created-tools");

    let s = status_with_env(Some(&empty_tools), &BTreeMap::new()).unwrap();
    assert!(!s.installed);
    assert!(!s.managed_installed);
    assert!(!s.manifest_present);
    assert_eq!(s.ghidra_source, ToolchainSource::Missing);
    assert_eq!(s.java_source, ToolchainSource::Missing);
    assert!(!empty_tools.exists(), "status must remain read-only");
}

#[test]
fn cli_smoke_status_verify_and_usage_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_tools = tmp.path().join("empty-tools");
    let tools_arg = empty_tools.to_str().unwrap();

    let (code, stdout, stderr) = run_cli(
        &["toolchain", "status", "--tools-dir", tools_arg, "--json"],
        &[],
    );
    assert_eq!(code, 0, "{stderr}");
    let st: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(st["installed"], false);
    assert_eq!(st["ghidra_source"], "missing");
    assert_eq!(st["java_source"], "missing");
    assert!(!empty_tools.exists());

    let (code, stdout, stderr) = run_cli(
        &["toolchain", "verify", "--tools-dir", tools_arg, "--json"],
        &[],
    );
    assert_eq!(code, 2, "stdout={stdout}\nstderr={stderr}");
    let vr: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(vr["valid"], false);
    assert!(!vr["issues"].as_array().unwrap().is_empty());

    // Invalid subcommands / targets exit 1.
    assert_eq!(run_cli(&["toolchain"], &[]).0, 1);
    assert_eq!(run_cli(&["toolchain", "nope"], &[]).0, 1);
    assert_eq!(run_cli(&["toolchain", "install"], &[]).0, 1);
    assert_eq!(run_cli(&["toolchain", "install", "other"], &[]).0, 1);
    assert_eq!(run_cli(&["toolchain", "status", "extra"], &[]).0, 1);
    assert_eq!(run_cli(&["toolchain", "--help"], &[]).0, 0);

    // `toolchain install ghidra --source-dir <empty>` fails closed without network.
    fs::create_dir_all(&empty_tools).unwrap();
    let empty_src = tmp.path().join("empty-src");
    fs::create_dir_all(&empty_src).unwrap();
    let (code, _, stderr) = run_cli(
        &[
            "toolchain",
            "install",
            "ghidra",
            "--tools-dir",
            tools_arg,
            "--source-dir",
            empty_src.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("missing ghidra archive"), "{stderr}");
    assert!(!empty_tools.join("manifest.json").exists());
    assert_no_staging_leftovers(&empty_tools);
}

#[test]
fn tampered_or_corrupt_manifest_fails_verify_with_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("archives");
    let tools_dir = tmp.path().join("tools");
    fs::create_dir_all(&src_dir).unwrap();

    let manifest = build_synthetic_fixtures(&src_dir, false);
    let installed = install_with_manifest_and_env(
        &manifest,
        &InstallOptions {
            tools_dir: Some(tools_dir.clone()),
            source_dir: Some(src_dir),
            force: false,
        },
        &BTreeMap::new(),
    )
    .unwrap();

    // Tamper sha256 in manifest.json -> verify_with_manifest rejects provenance.
    let mut disk: InstalledManifest =
        serde_json::from_slice(&fs::read(&installed.manifest_path).unwrap()).unwrap();
    disk.ghidra.sha256 = "f".repeat(64);
    fs::write(
        &installed.manifest_path,
        serde_json::to_vec_pretty(&disk).unwrap(),
    )
    .unwrap();
    let report = verify_with_manifest(Some(&tools_dir), &BTreeMap::new(), Some(&manifest)).unwrap();
    assert!(!report.valid);
    assert!(!report.manifest_valid);
    assert!(report.issues.iter().any(|i| i.contains("sha256")));

    // Corrupt manifest.json -> status surfaces manifest_error, CLI verify exits 2.
    fs::write(&installed.manifest_path, b"{corrupt json").unwrap();
    let st = status_with_env(Some(&tools_dir), &BTreeMap::new()).unwrap();
    assert!(!st.manifest_present);
    assert!(st.manifest_error.is_some());
    assert!(!st.installed);

    let (code, stdout, stderr) = run_cli(
        &[
            "toolchain",
            "verify",
            "--tools-dir",
            tools_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 2, "stdout={stdout}\nstderr={stderr}");
}
