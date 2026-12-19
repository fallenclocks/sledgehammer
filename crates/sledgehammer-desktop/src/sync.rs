//! Desktop integration for two-stage fail-closed Linked Framework Sync (`package-sync-v1`).
//!
//! All core preview, validation, staging, and branch-only git commit logic lives in the
//! shared [`sledgehammer_discover::sync`] module so Desktop Step 4 and the headless
//! `sledgehammer-discover goals sync-preview` / `sync-apply` CLI behave identically.
//! This module adds Desktop's trusted installed-checker authorization (`checkers/<framework-id>`)
//! and saved-report binding verification on top of that shared engine.

use crate::{
    data,
    imports::checker::Binding,
    profiles::{self, Profile},
};
use sledgehammer_discover::{inventory, project::Project, sync as core_sync};
use std::path::{Path, PathBuf};

#[cfg(test)]
pub use sledgehammer_discover::sync::format_sync_branch;
pub use sledgehammer_discover::sync::{apply_sync, SyncApplied, SyncPreview, SYNC_PROTOCOL};

const INSTALL_MSG: &str =
    "Install the matching framework profile and checker alongside Desktop, then reload the project.";
const CHANGED_MSG: &str = "The installed framework profile or checker changed during sync preview.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncPreviewRequest {
    pub(crate) project_root: PathBuf,
    pub(crate) exe_path: PathBuf,
    pub(crate) checkout_root: PathBuf,
    pub(crate) profile: Profile,
    pub(crate) release: u32,
    pub(crate) parent_package_dir: Option<PathBuf>,
}

fn to_core_request(req: &SyncPreviewRequest) -> Result<core_sync::SyncPreviewRequest, String> {
    let sync = req
        .profile
        .sync
        .as_ref()
        .ok_or("This profile does not declare [profiles.sync].")?;
    Ok(core_sync::SyncPreviewRequest {
        project_root: req.project_root.clone(),
        exe_path: req.exe_path.clone(),
        checkout_root: req.checkout_root.clone(),
        profile: core_sync::SyncProfile {
            framework_id: req.profile.framework_id.clone(),
            framework_name: req.profile.framework_name.clone(),
            profile_id: req.profile.slug.clone(),
            title: req.profile.title.clone(),
            exe: req.profile.exe.clone(),
            sync: core_sync::SyncConfig {
                protocol: sync.protocol.clone(),
                library: sync.library.clone(),
                table_path: sync.table_path.clone(),
                requirements: sync.requirements.clone(),
                branch_prefix: sync.branch_prefix.clone(),
            },
        },
        release: req.release,
        parent_package_dir: req.parent_package_dir.clone(),
    })
}

fn authorize_sync_checker(
    desktop_dir: &Path,
    profile: &Profile,
    project_root: &Path,
    project: &Project,
) -> Result<(PathBuf, Profile), String> {
    let Some(sync_cfg) = &profile.sync else {
        return Err("This profile does not declare [profiles.sync].".into());
    };
    if sync_cfg.protocol != SYNC_PROTOCOL {
        return Err("Unsupported sync protocol.".into());
    }
    let id = &profile.framework_id;
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(INSTALL_MSG.into());
    }

    // Resolve the trusted installed profile matching this profile's exact identity, pins, and sync config.
    let installed_matches: Vec<Profile> = profiles::installed()
        .into_iter()
        .flatten()
        .filter(|entry| profile.same_sync_checker(entry))
        .collect();
    if installed_matches.len() != 1 {
        return Err(INSTALL_MSG.into());
    }
    let installed = installed_matches.into_iter().next().unwrap();
    let expected_root = desktop_dir.join("profiles").join(id);
    if installed.root != expected_root {
        return Err(CHANGED_MSG.into());
    }

    // If the project's published report carries a saved framework binding, ensure it agrees.
    if let Ok(Some((_, report_manifest, _))) = data::manifest(project_root, project) {
        if let Ok(Some(binding)) = Binding::read(&report_manifest["offline_run"]) {
            if !binding.accepts(&installed)
                || binding
                    .matching(profiles::installed(), &installed.exe)
                    .as_ref()
                    != Some(&installed)
            {
                return Err(CHANGED_MSG.into());
            }
        }
    }

    inventory::open_file(
        desktop_dir,
        &Path::new("profiles").join(id).join(profiles::MANIFEST),
    )
    .map_err(|_| INSTALL_MSG)?;
    let helper_rel = Path::new("checkers").join(format!("{id}{}", std::env::consts::EXE_SUFFIX));
    inventory::open_file(desktop_dir, &helper_rel).map_err(|_| INSTALL_MSG)?;
    Ok((desktop_dir.join(helper_rel), installed))
}

/// Stage 1 (Production): Stage a verified portable package privately, invoke the trusted
/// installed `checkers/<framework-id>` binary with `sync-preview --json`, and independently
/// verify baseline, candidate, and manifest digests. Never modifies the linked checkout.
pub(crate) fn preview_sync(req: &SyncPreviewRequest) -> Result<SyncPreview, String> {
    let desktop = std::env::current_exe().map_err(|_| INSTALL_MSG)?;
    let desktop_dir = desktop
        .parent()
        .filter(|d| d.is_absolute())
        .ok_or(INSTALL_MSG)?
        .to_path_buf();
    let project = Project::open(&req.project_root)?;
    let (checker_exe, installed_profile) =
        authorize_sync_checker(&desktop_dir, &req.profile, &req.project_root, &project)?;

    let mut verified_req = req.clone();
    verified_req.profile = installed_profile.clone();

    preview_sync_with_checker(&verified_req, &checker_exe, &desktop_dir, || {
        let latest = Project::open(&req.project_root)?;
        authorize_sync_checker(&desktop_dir, &installed_profile, &req.project_root, &latest)
            .map(|_| ())
    })
}

pub(crate) fn preview_sync_with_checker<F>(
    req: &SyncPreviewRequest,
    checker_exe: &Path,
    checker_cwd: &Path,
    reverify_checker: F,
) -> Result<SyncPreview, String>
where
    F: Fn() -> Result<(), String>,
{
    let core_req = to_core_request(req)?;
    core_sync::preview_sync_with_checker(&core_req, checker_exe, checker_cwd, reverify_checker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::SyncConfig;
    use serde_json::json;
    use sledgehammer_discover::{
        goals::{
            open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
            GoalCandidate, GoalStatus,
        },
        goals_ops::synthesize_candidate_signatures,
        naming::file_sha256,
    };
    use sledgehammer_scan::{PeImage, TargetKind};
    use std::{
        fs,
        process::{Command, Stdio},
    };

    fn run_git(cwd: &Path, args: &[&str]) -> Result<String, String> {
        let mut cmd = Command::new("git");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let output = cmd
            .current_dir(cwd)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("git failed: {e}"))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
        String::from_utf8(output.stdout).map_err(|_| "non-utf8 git stdout".into())
    }

    #[cfg(unix)]
    fn write_stub_checker(dir: &Path, script_body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("stub-checker");
        fs::write(&path, format!("#!/usr/bin/env python3\n{script_body}")).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    #[cfg(windows)]
    fn write_stub_checker(dir: &Path, script_body: &str) -> PathBuf {
        let py = dir.join("stub_checker.py");
        fs::write(&py, script_body).unwrap();
        let bat = dir.join("stub-checker.cmd");
        fs::write(&bat, format!("@python \"{}\" %*\r\n", py.display())).unwrap();
        bat
    }

    fn init_git_repo(root: &Path, table_rel: &str, baseline_json: &str) {
        fs::create_dir_all(root).unwrap();
        let table_path = root.join(table_rel);
        fs::create_dir_all(table_path.parent().unwrap()).unwrap();
        fs::write(&table_path, baseline_json).unwrap();
        run_git(root, &["init", "-b", "main"]).unwrap();
        run_git(root, &["config", "user.name", "Sledgehammer Test"]).unwrap();
        run_git(root, &["config", "user.email", "test@example.invalid"]).unwrap();
        run_git(root, &["add", "."]).unwrap();
        run_git(root, &["commit", "-m", "initial baseline"]).unwrap();
    }

    fn setup_approved_project(tmp: &Path) -> (PathBuf, PathBuf, String, Profile) {
        let (project_root, _) = crate::fixture::fixture(tmp, 0);
        let exe_path = tmp.join("source/sample.exe");
        let exe_bytes = fs::read(&exe_path).unwrap();
        let build = file_sha256(&exe_bytes);
        let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
        let sample = sledgehammer_scan::testing::sample_game(0, false, false);
        let fn_rva = sample.expected[0].1;
        let sigs = synthesize_candidate_signatures(
            &img,
            None,
            TargetKind::Function,
            fn_rva,
            None,
            &[],
            &[],
        )
        .unwrap();

        let (mut cat, _) = open_or_init_project(&project_root).unwrap();
        let g = cat
            .add_custom_goal(
                Some("core.sample_fn"),
                "Sample Function",
                "Verified test function",
                Some("cap.core"),
                Some(TargetKind::Function),
            )
            .unwrap();
        let goal_id = g.id.clone();
        cat.propose_lead(
            &goal_id,
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: sigs,
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: None,
            },
            vec![EvidenceItem {
                id: "ev-sync-1".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "fixture test anchor".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
                attested_by: Some(
                    sledgehammer_discover::attest::Attestation::agent("test-agent").unwrap(),
                ),
            }],
        )
        .unwrap();
        cat.verify_goal(&goal_id, &img, &build).unwrap();
        cat.approve_goal(&goal_id, "Verified on fixture", false, &img, &build)
            .unwrap();
        assert_eq!(cat.get(&goal_id).unwrap().status, GoalStatus::Approved);
        save_to_project(&project_root, &cat).unwrap();

        let profile = Profile {
            framework_id: "sample-ext".into(),
            framework_name: "Sample EXT".into(),
            slug: "sample-game".into(),
            title: "Sample Game".into(),
            exe: "sample.exe".into(),
            installed: true,
            sync: Some(SyncConfig {
                protocol: SYNC_PROTOCOL.into(),
                library: "samplex.core".into(),
                table_path: "data/addrlib/sample-ids.json".into(),
                requirements: None,
                branch_prefix: "sledgehammer".into(),
            }),
            ..Default::default()
        };
        (project_root, exe_path, build, profile)
    }

    const VALID_STUB_CHECKER: &str = r#"
import hashlib, json, os, sys

args = sys.argv[1:]
assert args[0] == "sync-preview" and args[1] == "--json", args
opts = {}
i = 2
while i < len(args):
    opts[args[i]] = args[i + 1]
    i += 2

baseline_bytes = open(opts["--baseline"], "rb").read()
baseline_sha = hashlib.sha256(baseline_bytes).hexdigest()
manifest_bytes = open(os.path.join(opts["--package"], "manifest.json"), "rb").read()
payload_bytes = open(os.path.join(opts["--package"], "table.shrt"), "rb").read()
manifest = json.loads(manifest_bytes)
manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
payload_sha = hashlib.sha256(payload_bytes).hexdigest()
assert manifest_sha == opts["--manifest-sha256"]

table = json.loads(baseline_bytes)
table["table_version"] = table.get("table_version", 1) + 1
table["builds"][manifest["build"]] = {
    "offsets": {s["key"]: s["id"] for s in manifest["symbols"] if s["status"] == "available"},
    "held": [s["key"] for s in manifest["symbols"] if s["status"] != "available"],
}
candidate_bytes = (json.dumps(table, indent=2, sort_keys=True) + "\n").encode("utf-8")
with open(opts["--out-candidate"], "wb") as f:
    f.write(candidate_bytes)
candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()

summary = {
    "schema": "sledgehammer.sync-preview/1",
    "protocol": "package-sync-v1",
    "framework": "sample-ext",
    "library": manifest["library"],
    "build": manifest["build"],
    "release": manifest["release"],
    "manifest_sha256": manifest_sha,
    "payload_sha256": payload_sha,
    "baseline_sha256": baseline_sha,
    "candidate_sha256": candidate_sha,
    "table_revision": table["table_version"],
    "min_reader": 1,
    "diff": {
        "added": [s["key"] for s in manifest["symbols"] if s["status"] == "available"],
        "moved": [],
        "restored": [],
        "held": [s["key"] for s in manifest["symbols"] if s["status"] != "available"],
        "unchanged": [],
    },
    "warnings": [],
}
if os.environ.get("TAMPER_CANDIDATE_SHA") == "1":
    summary["candidate_sha256"] = "0" * 64
print(json.dumps(summary))
"#;

    #[test]
    fn preview_verifies_independently_and_apply_commits_only_table_to_new_branch() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", &baseline);
        let main_before = run_git(&checkout, &["rev-parse", "refs/heads/main"])
            .unwrap()
            .trim()
            .to_owned();

        let checker = write_stub_checker(tmp.path(), VALID_STUB_CHECKER);
        let req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path,
            checkout_root: checkout.clone(),
            profile,
            release: 1,
            parent_package_dir: None,
        };

        // Stage 1: Preview is strictly read-only on the linked checkout.
        let preview = preview_sync_with_checker(&req, &checker, tmp.path(), || Ok(())).unwrap();
        assert_eq!(preview.library, "samplex.core");
        assert_eq!(preview.release, 1);
        assert_eq!(preview.diff.added, vec!["core.sample_fn"]);
        assert!(preview.branch_name.starts_with(&format!(
            "sledgehammer/r1-{}",
            &preview.manifest_sha256[..8]
        )));
        assert_eq!(
            run_git(
                &checkout,
                &["status", "--porcelain", "--untracked-files=all"]
            )
            .unwrap()
            .trim(),
            ""
        );
        assert_eq!(
            fs::read_to_string(checkout.join("data/addrlib/sample-ids.json")).unwrap(),
            baseline
        );
        assert!(fs::canonicalize(&preview.staged_dir)
            .unwrap()
            .starts_with(fs::canonicalize(&project_root).unwrap()));

        // Stage 2: Apply creates new branch, writes ONLY table_path, leaves main untouched.
        let applied = apply_sync(&project_root, &preview).unwrap();
        assert_eq!(applied.branch, preview.branch_name);
        assert_eq!(applied.candidate_sha256, preview.candidate_sha256);

        let head_branch = run_git(&checkout, &["symbolic-ref", "--short", "HEAD"])
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(head_branch, preview.branch_name);
        assert_ne!(head_branch, "main");

        // `main` must be completely untouched.
        let main_after = run_git(&checkout, &["rev-parse", "refs/heads/main"])
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(main_before, main_after);

        // Commit touched ONLY data/addrlib/sample-ids.json (zero packages or private files).
        let touched = run_git(
            &checkout,
            &["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
        )
        .unwrap();
        assert_eq!(touched.trim(), "data/addrlib/sample-ids.json");
        assert_eq!(
            run_git(
                &checkout,
                &["status", "--porcelain", "--untracked-files=all"]
            )
            .unwrap()
            .trim(),
            ""
        );
        let written_sha =
            file_sha256(&fs::read(checkout.join("data/addrlib/sample-ids.json")).unwrap());
        assert_eq!(written_sha, preview.candidate_sha256);

        // Applying the same preview a second time must fail closed (branch already exists / baseline changed).
        assert!(apply_sync(&project_root, &preview).is_err());
    }

    #[test]
    fn preview_and_apply_fail_closed_on_tampering_dirty_tree_or_stale_baseline() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", &baseline);

        // 1. Tampered candidate_sha256 from checker fails closed.
        let bad_checker = write_stub_checker(
            tmp.path(),
            &VALID_STUB_CHECKER.replace(
                "if os.environ.get(\"TAMPER_CANDIDATE_SHA\") == \"1\":",
                "if True:",
            ),
        );
        let req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path: exe_path.clone(),
            checkout_root: checkout.clone(),
            profile: profile.clone(),
            release: 1,
            parent_package_dir: None,
        };
        let err = preview_sync_with_checker(&req, &bad_checker, tmp.path(), || Ok(())).unwrap_err();
        assert!(err.contains("Candidate SHA-256 mismatch"), "{err}");

        // 2. Valid preview, then dirty working tree -> apply fails closed without creating branch.
        let good_dir = tmp.path().join("good");
        fs::create_dir_all(&good_dir).unwrap();
        let good_checker = write_stub_checker(&good_dir, VALID_STUB_CHECKER);
        let preview =
            preview_sync_with_checker(&req, &good_checker, tmp.path(), || Ok(())).unwrap();

        fs::write(checkout.join("untracked.txt"), "dirty").unwrap();
        let dirty_err = apply_sync(&project_root, &preview).unwrap_err();
        assert!(
            dirty_err.contains("uncommitted or untracked"),
            "{dirty_err}"
        );
        fs::remove_file(checkout.join("untracked.txt")).unwrap();

        // 3. Baseline changed on disk between preview and apply -> fails closed.
        let altered =
            json!({"format": 1, "game": "sample", "table_version": 9, "ids": {}, "builds": {}})
                .to_string();
        fs::write(checkout.join("data/addrlib/sample-ids.json"), &altered).unwrap();
        run_git(&checkout, &["add", "data/addrlib/sample-ids.json"]).unwrap();
        run_git(&checkout, &["commit", "-m", "external edit"]).unwrap();
        let stale_err = apply_sync(&project_root, &preview).unwrap_err();
        assert!(stale_err.contains("Baseline table changed"), "{stale_err}");

        // 4. Re-preview on updated baseline, then tamper staged candidate -> fails closed.
        let preview2 =
            preview_sync_with_checker(&req, &good_checker, tmp.path(), || Ok(())).unwrap();
        fs::write(&preview2.staged_candidate_path, r#"{"tampered":true}"#).unwrap();
        let cand_err = apply_sync(&project_root, &preview2).unwrap_err();
        assert!(
            cand_err.contains("Staged candidate table changed"),
            "{cand_err}"
        );

        // Confirm checkout is still on `main` and no sync branch was created.
        assert_eq!(
            run_git(&checkout, &["symbolic-ref", "--short", "HEAD"])
                .unwrap()
                .trim(),
            "main"
        );
    }

    #[test]
    fn branch_naming_distinguishes_same_build_releases_and_rejects_main() {
        let m1 = "1".repeat(64);
        let m2 = "2".repeat(64);
        let b1 = format_sync_branch("sledgehammer", 1, &m1).unwrap();
        let b2 = format_sync_branch("sledgehammer", 2, &m2).unwrap();
        assert_eq!(b1, "sledgehammer/r1-11111111");
        assert_eq!(b2, "sledgehammer/r2-22222222");
        assert_ne!(b1, b2);
        assert!(format_sync_branch("main", 1, &m1).is_err());
        assert!(format_sync_branch("master", 1, &m1).is_err());
        assert!(format_sync_branch("sledgehammer", 0, &m1).is_err());
    }

    #[test]
    fn preview_rejects_mutating_checker_and_apply_rejects_goals_change_or_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", &baseline);

        // 1. Overlapping project/checkout path fails closed.
        let overlap_req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path: exe_path.clone(),
            checkout_root: project_root.clone(),
            profile: profile.clone(),
            release: 1,
            parent_package_dir: None,
        };
        let stub = write_stub_checker(tmp.path(), VALID_STUB_CHECKER);
        let overlap_err =
            preview_sync_with_checker(&overlap_req, &stub, tmp.path(), || Ok(())).unwrap_err();
        assert!(
            overlap_err.contains("separate directories"),
            "{overlap_err}"
        );

        // 2. A checker that mutates the baseline during read-only preview fails closed.
        let mutating_dir = tmp.path().join("mutating");
        fs::create_dir_all(&mutating_dir).unwrap();
        let mutating_checker = write_stub_checker(
            &mutating_dir,
            &VALID_STUB_CHECKER.replace(
                "candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()",
                "candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()\nopen(opts['--baseline'], 'wb').write(b'{\"mutated\":true}')",
            ),
        );
        let req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path,
            checkout_root: checkout.clone(),
            profile,
            release: 1,
            parent_package_dir: None,
        };
        let mut_err =
            preview_sync_with_checker(&req, &mutating_checker, tmp.path(), || Ok(())).unwrap_err();
        assert!(mut_err.contains("Baseline table changed"), "{mut_err}");
        // Restore baseline before testing goals.json change between preview and apply.
        run_git(
            &checkout,
            &["checkout", "--", "data/addrlib/sample-ids.json"],
        )
        .unwrap();

        // 3. Changing goals.json between preview and apply fails closed without creating a branch.
        let preview = preview_sync_with_checker(&req, &stub, tmp.path(), || Ok(())).unwrap();
        let (mut cat, _) = open_or_init_project(&project_root).unwrap();
        cat.add_custom_goal(None, "Extra unapproved goal", "", None, None)
            .unwrap();
        save_to_project(&project_root, &cat).unwrap();
        let goals_err = apply_sync(&project_root, &preview).unwrap_err();
        assert!(goals_err.contains("Goal catalog changed"), "{goals_err}");
        assert_eq!(
            run_git(&checkout, &["symbolic-ref", "--short", "HEAD"])
                .unwrap()
                .trim(),
            "main"
        );
    }

    #[test]
    fn utf8_bom_json_gives_actionable_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let bom_baseline = "\u{FEFF}{\"format\":1,\"game\":\"sample\",\"table_version\":1,\"ids\":{},\"builds\":{}}";
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", bom_baseline);
        let checker = write_stub_checker(tmp.path(), VALID_STUB_CHECKER);
        let req = SyncPreviewRequest {
            project_root,
            exe_path,
            checkout_root: checkout,
            profile,
            release: 1,
            parent_package_dir: None,
        };
        let err = preview_sync_with_checker(&req, &checker, tmp.path(), || Ok(())).unwrap_err();
        assert!(err.contains("UTF-8 BOM"), "{err}");
    }
}
