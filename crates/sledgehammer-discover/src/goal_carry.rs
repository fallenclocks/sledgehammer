//! Carries approved goals from the previous build of a game to the current one.
//!
//! While a build is current, [`save_baseline`] saves its address database in the project,
//! because an update replaces the executable. After the update, [`carry`] follows every
//! approved goal with [`crate::carry`] and approves it again on the new build when two
//! independent roads agree on its new place. Everything else stays on hold with a reason.
//!
//! A carry repeats an approval that exists. It never approves a goal for the first time and
//! never overrules a hold, a proposal or a contradiction on the new build. It says where the
//! function or field is, not that it still behaves the same.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::{is_valid_sha256, PeImage, TargetKind};

use crate::address_db::{build_address_db, AddressDb, AddressDbCounts, ADDRESS_DB_SCHEMA};
use crate::carry::{BuildPair, Carried, Target};
use crate::goals::{
    load_from_project, open_or_init_project, save_to_project, CarryTarget, Goal, GoalCandidate,
    GoalCatalog, GoalStatus, HeldApproval,
};
use crate::naming::file_sha256;
use crate::project::{atomic, read_private, Project};
use crate::roads::RoadClaim;

/// Schema identifier of a [`Report`].
pub const REPORT_SCHEMA: &str = "sledgehammer.goal-carry/1";

/// File name of the last [`Report`] in a project.
pub const REPORT_FILE: &str = "goal-carry.json";

/// Largest saved database read back.
const MAX_BASELINE_BYTES: u64 = 1 << 30;

/// The project file that holds the address database of `build`.
#[must_use]
pub fn baseline_file(build: &str) -> PathBuf {
    let short: String = build.chars().take(16).collect();
    PathBuf::from(format!("carry-baseline-{short}.json"))
}

/// Saves the address database of the current executable for a later carry. Does nothing when
/// the project already holds it. Returns whether it wrote the file.
///
/// # Errors
/// An invalid image or digest, or a file that cannot be written.
pub fn save_baseline(project: &Path, image: &PeImage<'_>, build: &str) -> Result<bool, String> {
    if !is_valid_sha256(build) {
        return Err("invalid build digest".into());
    }
    let path = project.join(baseline_file(build));
    if path.is_file() {
        return Ok(false);
    }
    let db = build_address_db(image, build)?;
    atomic(&path, &serde_json::to_vec(&db).map_err(|e| e.to_string())?)?;
    Ok(true)
}

/// [`save_baseline`] for a project whose record is missing: reads `exe` only then, and
/// refuses it when it is no longer `build`.
///
/// # Errors
/// As [`save_baseline`], or an executable that cannot be read or has changed.
pub fn save_missing_baseline(project: &Path, exe: &Path, build: &str) -> Result<bool, String> {
    if project.join(baseline_file(build)).is_file() {
        return Ok(false);
    }
    let bytes = std::fs::read(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    if file_sha256(&bytes) != build {
        return Err("The executable is not the one this project was indexed from.".into());
    }
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    save_baseline(project, &image, build)
}

fn read_baseline(project: &Path, build: &str) -> Result<Option<AddressDb>, String> {
    let name = baseline_file(build);
    if !project.join(&name).is_file() {
        return Ok(None);
    }
    let bytes = read_private(project, &name, MAX_BASELINE_BYTES).map_err(|e| e.to_string())?;
    let db: AddressDb =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", name.display()))?;
    if db.build != build {
        return Err(format!("{} is of another build", name.display()));
    }
    Ok(Some(db))
}

/// What the old build was compared from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Baseline {
    /// The database saved while the build was current.
    Saved,
    /// The old executable.
    OldExe,
    /// Neither. Only the approved signatures can place a goal.
    None,
}

/// One old build the approvals came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceBuild {
    /// Its SHA-256.
    pub build: String,
    /// What it was compared from.
    pub baseline: Baseline,
}

/// One approval that moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedGoal {
    /// The goal.
    pub goal_id: String,
    /// Its target kind.
    pub kind: TargetKind,
    /// The build it came from.
    pub from_build: String,
    /// Its address, or field offset, on that build.
    pub from_value: u32,
    /// Where it went, and why.
    #[serde(flatten)]
    pub carried: Carried,
}

/// One approval that stays on hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftGoal {
    /// The goal.
    pub goal_id: String,
    /// The build it was approved on.
    pub from_build: String,
    /// Plain-English reason.
    pub reason: String,
    /// The roads found, if it got that far.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roads: Vec<RoadClaim>,
}

/// What [`carry`] did. It holds addresses, so it stays in the private project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Always [`REPORT_SCHEMA`].
    pub schema: String,
    /// The current build.
    pub build: String,
    /// The old builds.
    pub sources: Vec<SourceBuild>,
    /// Approvals that moved, prerequisites first.
    pub carried: Vec<CarriedGoal>,
    /// Approvals that stay on hold.
    pub left: Vec<LeftGoal>,
    /// Approvals copied from a project of the same executable, unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copied: Vec<String>,
    /// Goals already approved on the current build, so there was nothing to do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_approved: Vec<String>,
    /// `true` when nothing was written.
    pub dry_run: bool,
}

impl Report {
    /// Saves the report in the private project.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn save(&self, project: &Path) -> Result<PathBuf, String> {
        let path = project.join(REPORT_FILE);
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        atomic(&path, &bytes)?;
        Ok(path)
    }

    /// Adds what a carry from another old project did.
    pub fn append(&mut self, other: Self) {
        self.sources.extend(other.sources);
        self.carried.extend(other.carried);
        self.left.extend(other.left);
        self.copied.extend(other.copied);
        self.already_approved.extend(other.already_approved);
    }
}

/// Inputs of [`carry`] besides the project and its executable.
pub struct Options<'a> {
    /// The project of the previous build. `None` when the same project was indexed again.
    pub from: Option<&'a Path>,
    /// The previous executable with its SHA-256, when it still exists.
    pub old_exe: Option<(&'a PeImage<'a>, &'a str)>,
    /// Goals to leave out without a word.
    pub skip: &'a BTreeSet<String>,
    /// Refuses a goal at its new place, for example inside protected code.
    pub allow: &'a dyn Fn(&Goal) -> Result<(), String>,
    /// Report only.
    pub dry_run: bool,
}

impl Default for Options<'_> {
    fn default() -> Self {
        static NONE: BTreeSet<String> = BTreeSet::new();
        Self {
            from: None,
            old_exe: None,
            skip: &NONE,
            allow: &|_| Ok(()),
            dry_run: false,
        }
    }
}

/// The approvals of `catalog`, standing or put on hold by a build change, prerequisites first.
fn approvals(catalog: &GoalCatalog) -> Result<Vec<(Goal, HeldApproval)>, String> {
    Ok(catalog
        .topological_order()?
        .iter()
        .filter_map(|id| catalog.get(id))
        .filter_map(|goal| {
            let held = match goal.status {
                GoalStatus::Approved => HeldApproval {
                    approval: goal.approval.clone()?,
                    candidate: goal.candidate.clone()?,
                },
                GoalStatus::Held => goal.held_approval.clone()?,
                _ => return None,
            };
            Some((goal.clone(), held))
        })
        .collect())
}

/// How many approvals in `project` are of an older build, so that a carry could bring them
/// back. Zero when the project holds no readable goals.
#[must_use]
pub fn waiting(project: &Path) -> usize {
    let (Ok(Some(catalog)), Ok(current)) = (load_from_project(project), Project::open(project))
    else {
        return 0;
    };
    approvals(&catalog).map_or(0, |all| {
        all.iter()
            .filter(|(_, held)| held.approval.build != current.main_sha256)
            .count()
    })
}

/// Carries every approval of an older build that two independent roads place on this one.
///
/// `image` is the executable of `project` and `build` its SHA-256.
///
/// # Errors
/// A project, database or executable that cannot be read or does not fit, or a catalog that
/// cannot be saved. A goal that cannot be carried is no error: see [`Report::left`].
pub fn carry(
    project: &Path,
    image: &PeImage<'_>,
    build: &str,
    options: &Options<'_>,
) -> Result<Report, String> {
    let project = &project.canonicalize().map_err(|e| e.to_string())?;
    let (mut catalog, _) = open_or_init_project(project)?;
    if catalog.build != build {
        return Err("The executable is not the one this project was indexed from.".into());
    }
    let source_dir = match options.from {
        Some(dir) => dir.canonicalize().map_err(|e| e.to_string())?,
        None => project.clone(),
    };
    let found = if options.from.is_some() {
        let old = load_from_project(&source_dir)?.ok_or("The previous project holds no goals.")?;
        if Project::open(&source_dir)?.main_sha256 != old.build {
            return Err(
                "The previous project was indexed again since its goals were saved.".into(),
            );
        }
        approvals(&old)?
    } else {
        approvals(&catalog)?
    };

    let mut report = Report {
        schema: REPORT_SCHEMA.to_owned(),
        build: build.to_owned(),
        sources: Vec::new(),
        carried: Vec::new(),
        left: Vec::new(),
        copied: Vec::new(),
        already_approved: Vec::new(),
        dry_run: options.dry_run,
    };
    let mut pairs: BTreeMap<String, BuildPair> = BTreeMap::new();
    for (goal, held) in &found {
        if options.skip.contains(&goal.id) {
            continue;
        }
        if catalog
            .get(&goal.id)
            .is_some_and(|g| g.status == GoalStatus::Approved)
        {
            report.already_approved.push(goal.id.clone());
            continue;
        }
        let from_build = held.approval.build.as_str();
        let left = |(reason, roads)| LeftGoal {
            goal_id: goal.id.clone(),
            from_build: from_build.to_owned(),
            reason,
            roads,
        };
        if from_build == build {
            match copy_one(&mut catalog, goal, options) {
                Ok(()) => report.copied.push(goal.id.clone()),
                Err(reason) => report.left.push(left((reason, Vec::new()))),
            }
            continue;
        }
        if !pairs.contains_key(from_build) {
            let (pair, baseline) = build_pair(&source_dir, from_build, options, image, build)?;
            report.sources.push(SourceBuild {
                build: from_build.to_owned(),
                baseline,
            });
            pairs.insert(from_build.to_owned(), pair);
        }
        match carry_one(&mut catalog, goal, held, &pairs[from_build], options, image) {
            Ok(carried) => report.carried.push(CarriedGoal {
                goal_id: goal.id.clone(),
                kind: goal.kind,
                from_build: from_build.to_owned(),
                from_value: held.candidate.rva.unwrap_or_default(),
                carried,
            }),
            Err(why) => report.left.push(left(why)),
        }
    }
    if !options.dry_run && !(report.carried.is_empty() && report.copied.is_empty()) {
        save_to_project(project, &catalog)?;
    }
    Ok(report)
}

fn build_pair(
    source_dir: &Path,
    from_build: &str,
    options: &Options<'_>,
    image: &PeImage<'_>,
    build: &str,
) -> Result<(BuildPair, Baseline), String> {
    let old_exe = options
        .old_exe
        .filter(|(_, sha)| *sha == from_build)
        .map(|(image, _)| image);
    let saved = read_baseline(source_dir, from_build)?;
    let (db, baseline) = match (saved, old_exe) {
        (_, Some(old)) => (build_address_db(old, from_build)?, Baseline::OldExe),
        (Some(db), None) => (db, Baseline::Saved),
        (None, None) => (
            AddressDb {
                schema: ADDRESS_DB_SCHEMA.to_owned(),
                revision: 1,
                build: from_build.to_owned(),
                image_base: 0,
                next_id: 1,
                functions: Vec::new(),
                vtables: Vec::new(),
                counts: AddressDbCounts::default(),
            },
            Baseline::None,
        ),
    };
    Ok((BuildPair::new(&db, old_exe, image, build)?, baseline))
}

/// Why a prerequisite keeps the goal back, if one does.
fn check_prerequisites(catalog: &GoalCatalog, goal: &Goal) -> Result<(), String> {
    match goal.depends_on.iter().find(|id| {
        catalog
            .get(id)
            .is_none_or(|g| g.status != GoalStatus::Approved)
    }) {
        Some(first) => Err(format!(
            "It needs '{first}', which is not approved on this build."
        )),
        None => Ok(()),
    }
}

fn copy_one(catalog: &mut GoalCatalog, goal: &Goal, options: &Options<'_>) -> Result<(), String> {
    check_prerequisites(catalog, goal)?;
    (options.allow)(goal)?;
    catalog.copy_approval(goal).map(|_| ())
}

fn carry_one(
    catalog: &mut GoalCatalog,
    goal: &Goal,
    held: &HeldApproval,
    pair: &BuildPair,
    options: &Options<'_>,
    image: &PeImage<'_>,
) -> Result<Carried, (String, Vec<RoadClaim>)> {
    let old = &held.candidate;
    let Some(value) = old.rva else {
        return Err(("The approval records no address.".into(), Vec::new()));
    };
    check_prerequisites(catalog, goal).map_err(|reason| (reason, Vec::new()))?;
    let carried = pair
        .follow(
            &Target {
                kind: old.kind,
                value,
                fn_rva: old.fn_rva,
                signatures: &old.signatures,
            },
            image,
        )
        .map_err(|left| (left.reason, left.roads))?;
    let probe = Goal {
        candidate: Some(GoalCandidate {
            rva: Some(carried.value),
            fn_rva: carried.fn_rva,
            ..old.clone()
        }),
        ..goal.clone()
    };
    let build = catalog.build.clone();
    (options.allow)(&probe)
        .and_then(|()| {
            catalog
                .carry_approval(
                    goal,
                    held,
                    &CarryTarget {
                        value: carried.value,
                        fn_rva: carried.fn_rva,
                        signatures: carried.signatures.clone(),
                        evidence: carried
                            .evidence()
                            .iter()
                            .map(|e| e.as_str().to_owned())
                            .collect(),
                    },
                    image,
                    &build,
                )
                .map(|_| ())
        })
        .map_err(|reason| (reason, carried.roads.clone()))?;
    Ok(carried)
}
