//! Only an installed, pinned framework may select its adjacent checker.
use crate::data::{manifest, Request, ResultReport, Results, Snapshot};
use crate::profiles::{self, Profile};
use serde_json::{json, Value};
use sledgehammer_discover::{
    inventory::{self, Kind},
    offline::Framework,
    project::{Project, Status},
};
use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const INSTALL: &str =
    "Install the matching framework profile and checker with Desktop, then reload the project.";
const PINS: &str =
    "Missing framework pins. Open a project created with the matching framework profile.";
const INCOMPLETE: &str = "Incomplete report. Finish indexing and publishing the project first.";
const REFUSED: &str = "Verification failed. Choose the executable used to index this project.";
const INVALID: &str =
    "Unexpected framework response. Reload the project and verify the installed checker version.";
const CHANGED: &str = "The installed profile changed during the check. Reload the project.";

pub(crate) fn indexed(p: &Project, exe: &str) -> bool {
    p.sources.iter().any(|src| {
        src.kind == Kind::Exe
            && src.status == Status::Indexed
            && src.sha256.as_ref() == Some(&p.main_sha256)
            && src
                .locator
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(exe))
    })
}

pub(crate) enum Binding {
    Guided(Framework),
    Legacy([String; 2]),
}

impl Binding {
    pub(crate) fn read(run: &Value) -> Result<Option<Self>, String> {
        let Some(value) = run.get("framework") else {
            return Ok(pins(run).ok().map(Self::Legacy));
        };
        let mut identity: Framework = serde_json::from_value(value.clone())
            .map_err(|_| "Invalid saved framework identity.")?;
        identity.validate()?;
        let inputs = run["inputs_sha256"].as_object().ok_or(PINS)?;
        if inputs.contains_key("engine_pack") || inputs.contains_key("directions") {
            identity.pins = Some(pins(run)?);
        } else if run["stages"]["index"] != true || run["stages"]["publish"] != true {
            return Err(INCOMPLETE.into());
        }
        Ok(Some(Self::Guided(identity)))
    }

    pub(crate) fn accepts(&self, p: &Profile) -> bool {
        match self {
            Self::Guided(id) => {
                id.framework_id == p.framework_id && id.profile_id == p.slug && id.pins == p.pins
            }
            Self::Legacy(pair) => p.pins.as_ref() == Some(pair),
        }
    }

    pub(crate) fn matching(
        &self,
        catalog: Vec<Result<Profile, String>>,
        exe: &str,
    ) -> Option<Profile> {
        let mut candidates = catalog
            .into_iter()
            .flatten()
            .filter(|profile| profile.exe.eq_ignore_ascii_case(exe) && self.accepts(profile));
        let first = candidates.next()?;
        candidates.next().is_none().then_some(first)
    }
}

fn authorize(
    dir: &Path,
    profile: &Profile,
    binding: &Binding,
) -> Result<std::path::PathBuf, String> {
    let id = &profile.framework_id;
    if !profile.installed
        || !profile.check
        || id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(INSTALL.into());
    }
    let relative = Path::new("profiles").join(id);
    if profile.root != dir.join(&relative)
        || binding
            .matching(profiles::installed(), &profile.exe)
            .as_ref()
            != Some(profile)
    {
        return Err(CHANGED.into());
    }
    inventory::open_file(dir, &relative.join("sledgehammer.toml")).map_err(|_| INSTALL)?;
    let helper = Path::new("checkers").join(format!("{id}{}", std::env::consts::EXE_SUFFIX));
    inventory::open_file(dir, &helper).map_err(|_| INSTALL)?;
    Ok(dir.join(helper))
}

pub(crate) fn pins(run: &Value) -> Result<[String; 2], String> {
    let get = |name: &str| {
        run["inputs_sha256"][name]
            .as_str()
            .filter(|v| sledgehammer_scan::is_valid_sha256(v))
            .map(str::to_owned)
            .ok_or(PINS)
    };
    let pair = [get("engine_pack")?, get("directions")?];
    if run["stages"]["index"] != true || run["stages"]["publish"] != true {
        return Err(INCOMPLETE.into());
    }
    Ok(pair)
}

pub(crate) fn check(q: &Request, p: &Project, s: &Snapshot) -> Result<Results, String> {
    if !indexed(p, &s.exe) {
        return Err("Open a project with an indexed main executable.".into());
    }
    let digest = match &s.report {
        ResultReport::Current {
            partial: false,
            digest,
            ..
        } => digest,
        ResultReport::Invalid(_) => {
            return Err("Stale or damaged report. Reload or republish the current project.".into())
        }
        _ => return Err(INCOMPLETE.into()),
    };
    let (_, m, _) = manifest(&q.root, p)?
        .filter(|(pin, _, _)| pin == digest)
        .ok_or("Report changed. Reload the project.")?;
    let saved = pins(&m["offline_run"])?;
    let binding = Binding::read(&m["offline_run"])?.ok_or(PINS)?;
    let desktop = std::env::current_exe().map_err(|_| INSTALL)?;
    let dir = desktop
        .parent()
        .filter(|d| d.is_absolute())
        .ok_or(INSTALL)?;
    let profile = s.profile.as_ref().ok_or(INSTALL)?;
    let helper = authorize(dir, profile, &binding)?;
    let absolute = |path: &Path| std::path::absolute(path).map_err(|_| REFUSED);
    let mut cmd = Command::new(helper);
    cmd.current_dir(dir)
        .args(["check", "--json", "--game"])
        .arg(absolute(Path::new(q.input.trim().trim_matches('"')))?)
        .arg("--project")
        .arg(absolute(&q.root)?)
        .arg("--framework")
        .arg(&profile.root);
    let bytes = invoke(cmd)?;
    authorize(dir, profile, &binding)?;
    validate(&bytes, s, digest, &saved, profile)
}

fn invoke(mut cmd: Command) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| INSTALL)?;
    let stdout = child.stdout.take().expect("piped stdout");
    const LIMIT: u64 = 65536;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => return Err(REFUSED.into()),
            Ok(Some(_)) if reader.is_finished() => break,
            Ok(_) if start.elapsed() < Duration::from_secs(120) => {
                thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(
                    "The framework checker stopped responding. Check the installation and retry."
                        .into(),
                );
            }
        }
    }
    reader
        .join()
        .ok()
        .and_then(Result::ok)
        .filter(|b| b.len() <= LIMIT as usize)
        .ok_or_else(|| INVALID.into())
}

fn validate(
    bytes: &[u8],
    s: &Snapshot,
    digest: &str,
    saved: &[String; 2],
    profile: &Profile,
) -> Result<Results, String> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let [pack, directions] = saved;
    let mut expected = json!({
        "schema":format!("{}.project-check/1",profile.framework_id),
        "scope":"offline", "status":"matched", "title":profile.game,
        "build":s.build, "revision":s.revision, "report_sha256":digest,
        "engine_pack_sha256":pack, "directions_sha256":directions,
        "indexed_sources":s.indexed
    });
    for key in &profile.required_checks {
        if expected.get(key).is_some() {
            return Err(INVALID.into());
        }
        expected[key] = json!("passed");
    }
    if v != expected {
        return Err(INVALID.into());
    }
    let mut rows = vec![
        ("Indexed sources".into(), s.indexed.to_string()),
        (format!("{} SHA-256", profile.exe), s.build.clone()),
        ("Project revision".into(), s.revision.clone()),
        ("Report SHA-256".into(), digest.into()),
        ("Engine pack SHA-256".into(), pack.clone()),
        ("Directions SHA-256".into(), directions.clone()),
    ];
    rows.extend(
        profile
            .required_checks
            .iter()
            .map(|key| (key.replace('_', " "), "Passed offline".into())),
    );
    let name = Path::new(&profile.exe)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&profile.exe);
    let note = format!(
        "{} verified the executable, report and profile pins offline. \
        This does not establish live compatibility.",
        profile.framework_name
    );
    Ok(Results {
        headline: format!("{name} build matches"),
        note,
        total: rows.len(),
        rows,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_profiled_runs_are_eligible() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let mut q = Request::open(root);
        let mut s = crate::data::load(&q).unwrap();
        assert_eq!(s.exe, "sample.exe");
        assert!(s.profile.is_none());
        q.view = crate::data::View::Check;
        q.input = "unused".into();
        assert_eq!(crate::data::load(&q).unwrap_err(), PINS);
        let p = Project::open(&q.root).unwrap();
        if let ResultReport::Current { partial, .. } = &mut s.report {
            *partial = true;
        }
        assert_eq!(check(&q, &p, &s).unwrap_err(), INCOMPLETE);
        s.report = ResultReport::Invalid("private".into());
        assert!(check(&q, &p, &s).unwrap_err().starts_with("Stale"));
    }

    #[test]
    fn independent_profile_requires_unique_identity_and_complete_response() {
        let saved = ["a".repeat(64), "b".repeat(64)];
        let profile = Profile {
            framework_id: "sample-kit".into(),
            framework_name: "Sample Kit".into(),
            game: "sample".into(),
            exe: "Sample.exe".into(),
            pins: Some(saved.clone()),
            required_checks: vec!["sample_validation".into()],
            ..Default::default()
        };
        let legacy = Binding::Legacy(saved.clone());
        let find = |catalog| legacy.matching(catalog, "sample.exe");
        assert_eq!(find(vec![Ok(profile.clone())]), Some(profile.clone()));
        assert!(find(vec![Ok(profile.clone()), Ok(profile.clone())]).is_none());
        assert!(legacy
            .matching(vec![Ok(profile.clone())], "another.exe")
            .is_none());
        assert!(!Binding::Legacy([saved[1].clone(), saved[0].clone()]).accepts(&profile));
        for (installed, check) in [(false, true), (true, false), (false, false)] {
            let denied = Profile {
                installed,
                check,
                ..profile.clone()
            };
            assert_eq!(
                authorize(Path::new("."), &denied, &legacy).unwrap_err(),
                INSTALL
            );
        }
        let mut run = json!({"inputs_sha256":{"engine_pack":saved[0],"directions":saved[1]},"stages":{"index":true,"publish":true}});
        assert_eq!(pins(&run).unwrap(), saved);
        run["stages"]["index"] = false.into();
        assert_eq!(pins(&run).unwrap_err(), INCOMPLETE);
        run["inputs_sha256"]["engine_pack"] = "bad".into();
        assert_eq!(pins(&run).unwrap_err(), PINS);
        let s = Snapshot {
            build: "c".repeat(64),
            revision: "d".repeat(64),
            indexed: 3,
            ..Default::default()
        };
        let digest = "e".repeat(64);
        let response = json!({"schema":"sample-kit.project-check/1","scope":"offline","status":"matched","title":"sample","build":s.build,"revision":s.revision,"report_sha256":digest,"engine_pack_sha256":saved[0],"directions_sha256":saved[1],"indexed_sources":3,"sample_validation":"passed"});
        let parse = |v: &Value| {
            validate(
                &serde_json::to_vec(v).unwrap(),
                &s,
                &digest,
                &saved,
                &profile,
            )
        };
        assert_eq!(parse(&response).unwrap().headline, "Sample build matches");
        for key in response.as_object().unwrap().keys() {
            let mut damaged = response.clone();
            damaged.as_object_mut().unwrap().remove(key);
            assert_eq!(parse(&damaged).unwrap_err(), INVALID);
            damaged[key] = "failed".into();
            assert_eq!(parse(&damaged).unwrap_err(), INVALID);
        }
        assert_eq!(
            validate(b"private output", &s, &digest, &saved, &profile).unwrap_err(),
            INVALID
        );
    }

    #[test]
    fn guided_identity_disambiguates_and_never_falls_back() {
        let pair = ["a".repeat(64), "b".repeat(64)];
        let first = Profile {
            framework_id: "studio".into(),
            slug: "one".into(),
            exe: "sample.exe".into(),
            pins: Some(pair.clone()),
            ..Default::default()
        };
        let second = Profile {
            slug: "two".into(),
            ..first.clone()
        };
        let catalog = || vec![Ok(first.clone()), Ok(second.clone())];
        let mut run = json!({"inputs_sha256":{"engine_pack":pair[0],"directions":pair[1]},"stages":{"index":true,"publish":true}});
        let read = |v: &Value| {
            Binding::read(v)
                .unwrap()
                .unwrap()
                .matching(catalog(), "Sample.exe")
        };
        assert!(read(&run).is_none());
        run["framework"] = json!({"framework_id":"studio","profile_id":"two"});
        assert_eq!(read(&run), Some(second.clone()));
        run["framework"]["framework_id"] = "other".into();
        assert!(read(&run).is_none());
        for invalid in [
            Value::Null,
            json!({}),
            json!({"framework_id":"../studio","profile_id":"one"}),
            json!({"framework_id":"studio","profile_id":"one","path":"private"}),
        ] {
            run["framework"] = invalid;
            assert!(Binding::read(&run).is_err());
        }
    }
}
