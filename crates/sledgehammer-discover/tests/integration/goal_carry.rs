//! Approved goals across game updates, on generated builds: what two independent roads
//! carry, what stays on hold and why.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use sledgehammer_discover::address_db::build_address_db;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::carry::{BuildPair, Carried, Left, Target};
use sledgehammer_discover::goal_carry::{
    baseline_file, carry, waiting, Baseline, Options, Report, REPORT_FILE,
};
use sledgehammer_discover::goals::{
    load_from_project, open_or_init_project, save_to_project, EvidenceItem, EvidenceKind,
    EvidenceStance, Goal, GoalCandidate, GoalCatalog, GoalStatus,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline;
use sledgehammer_discover::roads::Evidence;
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::{BytePattern, PeImage, Signature, TargetKind};

/// One generated function: an optional string it uses, a constant that makes its code
/// unique, and an optional field it reads.
#[derive(Clone)]
struct Func {
    name: &'static str,
    string: Option<&'static str>,
    imm: u32,
    field: Option<u8>,
}

fn func(name: &'static str, string: Option<&'static str>, imm: u32) -> Func {
    Func {
        name,
        string,
        imm,
        field: None,
    }
}

/// The first build. `Alpha` and `Delta` use a string of their own, `Beta` has only its code.
fn first() -> Vec<Func> {
    vec![
        func("before", Some("Synthetic::Before"), 0x1100_0001),
        func("alpha", Some("Synthetic::Alpha"), 0x1100_0002),
        func("middle", Some("Synthetic::Middle"), 0x1100_0003),
        func("beta", None, 0x1100_0004),
        func("after", Some("Synthetic::After"), 0x1100_0005),
        func("delta", Some("Synthetic::Delta"), 0x1100_0006),
        func("last", Some("Synthetic::Last"), 0x1100_0007),
    ]
}

struct Build {
    bytes: Vec<u8>,
    sha: String,
    funcs: Vec<(&'static str, u32)>,
    vtable: u32,
}

impl Build {
    fn new(funcs: &[Func]) -> Self {
        Self::with_slots(funcs, &["middle"])
    }

    /// `slots` are the methods of the class `Thing`; a second class shares the last one
    /// when it is named twice.
    fn with_slots(funcs: &[Func], slots: &[&str]) -> Self {
        let mut text = Blob::code(section_rva(0), 0x2000);
        let mut rdata = Blob::data(section_rva(1), 0x2000);
        let unwind = rdata.put(0x1F00, &[0x01, 0x00, 0x00, 0x00]);
        let mut pdata = Blob::data(section_rva(3), 0x1000);
        let mut placed = Vec::new();
        for (i, f) in funcs.iter().enumerate() {
            let at = 0x40 + i * 0x50;
            let start = text.put(at, &[0x48, 0x83, 0xEC, 0x28]);
            let mut end = at + 4;
            if let Some(s) = f.string {
                let s = rdata.put_cstr(0x20 + i * 0x40, s);
                text.put_lea_rcx(end, s);
                end += 7;
            }
            let mut body = vec![0xB8];
            body.extend_from_slice(&f.imm.to_le_bytes());
            if let Some(offset) = f.field {
                body.extend_from_slice(&[0x8B, 0x51, offset]);
            }
            body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
            text.put(end, &body);
            end += body.len();
            pdata.put_u32(i * 12, start);
            pdata.put_u32(i * 12 + 4, text.rva + end as u32);
            pdata.put_u32(i * 12 + 8, unwind);
            placed.push((f.name, start));
        }
        let find = |name: &str| placed.iter().find(|f| f.0 == name).unwrap().1;
        let methods: Vec<u32> = slots.iter().map(|s| find(s)).collect();
        let vtable = rdata.put_rtti_vtable(0x1000, DEFAULT_IMAGE_BASE, ".?AVThing@@", &methods);
        let bytes = PeBuilder::new()
            .data_directory(3, pdata.rva, (funcs.len() * 12) as u32)
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".data", SCN_DATA, vec![0; 0x200])
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .build_file();
        Self {
            sha: file_sha256(&bytes),
            bytes,
            funcs: placed,
            vtable,
        }
    }

    fn at(&self, name: &str) -> u32 {
        self.funcs.iter().find(|f| f.0 == name).unwrap().1
    }

    fn image(&self) -> PeImage<'_> {
        PeImage::from_file_bytes(&self.bytes).unwrap()
    }
}

/// The function's constant and what follows, for a function whose string load is before it.
fn code(imm: u32, before: i32) -> Signature {
    let b = imm.to_le_bytes();
    Signature::Pattern {
        pattern: BytePattern::parse(&format!(
            "B8 {:02X} {:02X} {:02X} {:02X}",
            b[0], b[1], b[2], b[3]
        ))
        .unwrap(),
        offset: -before,
        rip: None,
    }
}

fn string(s: &str) -> Signature {
    Signature::StringRef {
        string: s.into(),
        offset: -4,
        rip: None,
    }
}

fn follow(
    old: &Build,
    new: &Build,
    kind: TargetKind,
    value: u32,
    fn_rva: Option<u32>,
    signatures: &[Signature],
) -> Result<Carried, Left> {
    let db = build_address_db(&old.image(), &old.sha).unwrap();
    let image = new.image();
    let pair = BuildPair::new(&db, None, &image, &new.sha).unwrap();
    assert_eq!(pair.old_build(), old.sha);
    pair.follow(
        &Target {
            kind,
            value,
            fn_rva,
            signatures,
        },
        &image,
    )
}

fn follow_fn(old: &Build, new: &Build, name: &str, s: &[Signature]) -> Result<Carried, Left> {
    follow(old, new, TargetKind::Function, old.at(name), None, s)
}

#[test]
fn a_moved_function_is_carried_when_its_string_and_its_code_agree() {
    let old = Build::new(&first());
    let mut funcs = first();
    funcs.insert(0, func("new", Some("Synthetic::New"), 0x2200_0001));
    let new = Build::new(&funcs);
    let sigs = [code(0x1100_0002, 11), string("Synthetic::Alpha")];
    let carried = follow_fn(&old, &new, "alpha", &sigs).unwrap();
    assert_ne!(old.at("alpha"), new.at("alpha"));
    assert_eq!(carried.value, new.at("alpha"));
    assert_eq!(carried.signatures, sigs);
    assert_eq!(carried.body_changed, Some(false));
    let evidence = carried.evidence();
    assert!(evidence.contains(&Evidence::Strings), "{carried:?}");
    assert!(evidence.contains(&Evidence::CodeShape), "{carried:?}");
}

#[test]
fn a_function_with_only_its_code_needs_its_neighbours_to_agree() {
    let old = Build::new(&first());
    let sigs = [code(0x1100_0004, 4)];
    // Everything moved together: the same number of functions on both sides.
    let mut funcs = first();
    funcs.insert(0, func("new", Some("Synthetic::New"), 0x2200_0001));
    let new = Build::new(&funcs);
    let carried = follow_fn(&old, &new, "beta", &sigs).unwrap();
    assert_eq!(carried.value, new.at("beta"));
    assert!(carried.evidence().contains(&Evidence::Position));

    // A function was added right beside it, so position says nothing: one witness.
    let mut funcs = first();
    funcs.insert(3, func("new", None, 0x2200_0001));
    let new = Build::new(&funcs);
    let left = follow_fn(&old, &new, "beta", &sigs).unwrap_err();
    assert_eq!(
        left.reason,
        "Only one kind of evidence places it on this build."
    );
    assert!(left.roads.iter().all(|r| r.evidence == Evidence::CodeShape));
}

#[test]
fn roads_that_disagree_hold_the_function() {
    let old = Build::new(&first());
    let mut funcs = first();
    // The string moved to another function while the code stayed.
    funcs[1].string = Some("Synthetic::Other");
    funcs[3].string = Some("Synthetic::Alpha");
    let new = Build::new(&funcs);
    let sigs = [code(0x1100_0002, 11), string("Synthetic::Alpha")];
    let left = follow_fn(&old, &new, "alpha", &sigs).unwrap_err();
    assert_eq!(
        left.reason,
        "The checks name different places on this build."
    );
    let places: BTreeSet<u32> = left.roads.iter().map(|r| r.rva.0).collect();
    assert!(places.len() > 1, "{left:?}");
}

#[test]
fn a_rewritten_function_is_carried_with_new_signatures_and_marked() {
    let old = Build::new(&first());
    let mut funcs = first();
    funcs[1].imm = 0x3300_0002;
    let new = Build::new(&funcs);
    // Its only signature read the old code. Its string and its place still agree.
    let carried = follow_fn(&old, &new, "alpha", &[code(0x1100_0002, 11)]).unwrap();
    assert_eq!(carried.value, new.at("alpha"));
    assert_eq!(carried.dropped_signatures, 1);
    assert_eq!(carried.body_changed, Some(true));
    assert!(!carried.signatures.is_empty());
    for s in &carried.signatures {
        assert_eq!(s.resolve(&new.image()).unwrap().0, new.at("alpha"));
    }
}

#[test]
fn a_function_that_is_gone_stays_on_hold() {
    let old = Build::new(&first());
    let mut funcs = first();
    funcs.remove(1);
    let new = Build::new(&funcs);
    let sigs = [code(0x1100_0002, 11), string("Synthetic::Alpha")];
    let left = follow_fn(&old, &new, "alpha", &sigs).unwrap_err();
    assert_eq!(left.reason, "Nothing finds it on this build.");
}

/// Reads the field from the instruction after the constant.
fn field(s: &str) -> Signature {
    Signature::FieldInsn {
        pattern: None,
        string: Some(s.into()),
        type_name: None,
        slot: None,
        offset: 0,
        insn_index: 2,
        base_reg: Some(1),
    }
}

#[test]
fn a_field_is_carried_with_its_function_and_a_new_offset_needs_two_readers() {
    let with = |alpha: u8, delta: u8| {
        let mut funcs = first();
        funcs[1].field = Some(alpha);
        funcs[5].field = Some(delta);
        Build::new(&funcs)
    };
    let old = with(0x40, 0x40);
    let one = [field("Synthetic::Alpha")];
    let two = [field("Synthetic::Alpha"), field("Synthetic::Delta")];
    let go = |new: &Build, sigs: &[Signature]| {
        let kind = TargetKind::FieldOffset;
        follow(&old, new, kind, 0x40, Some(old.at("alpha")), sigs)
    };
    let mut moved = first();
    moved[1].field = Some(0x40);
    moved[5].field = Some(0x40);
    moved.insert(0, func("new", None, 0x2200_0001));
    let new = Build::new(&moved);
    let carried = go(&new, &one).unwrap();
    assert_eq!(carried.value, 0x40);
    assert_eq!(carried.fn_rva, Some(new.at("alpha")));

    let left = go(&with(0x48, 0x48), &one).unwrap_err();
    assert_eq!(
        left.reason,
        "The offset changed from 0x40 to 0x48 and only one function shows it."
    );
    assert_eq!(go(&with(0x48, 0x48), &two).unwrap().value, 0x48);
    let left = go(&with(0x48, 0x40), &two).unwrap_err();
    assert_eq!(
        left.reason,
        "Its signatures read different offsets on this build."
    );
}

#[test]
fn a_class_name_alone_does_not_carry_a_vtable() {
    let old = Build::new(&first());
    let mut funcs = first();
    funcs.insert(0, func("new", None, 0x2200_0001));
    let new = Build::with_slots(&funcs, &["middle", "last"]);
    let left = follow(&old, &new, TargetKind::Vtable, old.vtable, None, &[]).unwrap_err();
    assert_eq!(
        left.reason,
        "Only one kind of evidence places it on this build."
    );
    assert_eq!(left.roads[0].rva.0, new.vtable);
}

// ---- Whole projects.

const ALPHA: &str = "synthetic.alpha";
const BETA: &str = "synthetic.beta";
const DELTA: &str = "synthetic.delta";

fn index(root: &Path, project: &Path, build: &Build) {
    std::fs::create_dir_all(root).unwrap();
    std::fs::write(root.join("Fixture.exe"), &build.bytes).unwrap();
    let options = offline::Options {
        root: root.to_owned(),
        out: project.to_owned(),
        resume: project.exists(),
        ..offline::Options::default()
    };
    offline::run(&options, || false, |_| {}).unwrap();
}

/// Adds a goal with a reviewed candidate and approves it, as the owner would.
fn approve(cat: &mut GoalCatalog, build: &Build, id: &str, name: &str, signatures: Vec<Signature>) {
    if cat.get(id).is_none() {
        cat.add_custom_goal(Some(id), id, "Synthetic", None, Some(TargetKind::Function))
            .unwrap();
    }
    propose(cat, build, id, name, signatures);
    cat.approve_goal(id, "Seen on the fixture", false, &build.image(), &build.sha)
        .unwrap();
}

fn propose(cat: &mut GoalCatalog, build: &Build, id: &str, name: &str, signatures: Vec<Signature>) {
    let candidate = GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(build.at(name)),
        fn_rva: None,
        signatures,
        contract: Some("fn(this)".into()),
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: vec![],
        counterevidence: Some("A second match would rule it out.".into()),
    };
    let evidence = EvidenceItem {
        id: "review".into(),
        kind: EvidenceKind::StaticAnchor,
        stance: EvidenceStance::Supporting,
        summary: "Synthetic".into(),
        source_ref: "fixture".into(),
        build: build.sha.clone(),
        project_revision: None,
        target_value: candidate.rva,
        stale: false,
        attested_by: Some(Attestation::person("fixture").unwrap()),
    };
    cat.propose_lead(id, candidate, vec![evidence]).unwrap();
}

fn alpha_sigs() -> Vec<Signature> {
    vec![code(0x1100_0002, 11), string("Synthetic::Alpha")]
}

/// A project of `build` with the three goals approved. Delta needs Beta.
fn approved_project(tmp: &Path, build: &Build) -> std::path::PathBuf {
    let project = tmp.join("old");
    index(&tmp.join("game"), &project, build);
    let (mut cat, _) = open_or_init_project(&project).unwrap();
    approve(&mut cat, build, ALPHA, "alpha", alpha_sigs());
    approve(&mut cat, build, BETA, "beta", vec![code(0x1100_0004, 4)]);
    approve(
        &mut cat,
        build,
        DELTA,
        "delta",
        vec![code(0x1100_0006, 11), string("Synthetic::Delta")],
    );
    cat.set_dependencies(DELTA, vec![BETA.into()]).unwrap();
    save_to_project(&project, &cat).unwrap();
    project
}

/// The next build: everything moved, and a new function beside Beta hides its place.
fn second() -> Build {
    let mut funcs = first();
    funcs.insert(3, func("new", None, 0x2200_0001));
    funcs.insert(0, func("newer", Some("Synthetic::Newer"), 0x2200_0002));
    Build::new(&funcs)
}

fn goal(project: &Path, id: &str) -> Goal {
    let cat = load_from_project(project).unwrap().unwrap();
    cat.get(id).unwrap().clone()
}

fn run(project: &Path, from: Option<&Path>, build: &Build) -> Report {
    let options = Options {
        from,
        ..Options::default()
    };
    carry(project, &build.image(), &build.sha, &options).unwrap()
}

fn carried(report: &Report) -> Vec<&str> {
    report.carried.iter().map(|c| c.goal_id.as_str()).collect()
}

fn left(report: &Report) -> Vec<(&str, &str)> {
    report
        .left
        .iter()
        .map(|l| (l.goal_id.as_str(), l.reason.as_str()))
        .collect()
}

#[test]
fn approvals_move_to_the_project_of_the_next_build_and_the_one_after() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (Build::new(&first()), second());
    let old = approved_project(tmp.path(), &a);
    assert!(old.join(baseline_file(&a.sha)).is_file());
    let old_goals = std::fs::read(old.join("goals.json")).unwrap();
    let next = tmp.path().join("next");
    index(&tmp.path().join("game"), &next, &b);

    let report = run(&next, Some(&old), &b);
    assert_eq!(carried(&report), [ALPHA]);
    assert_eq!(
        left(&report),
        [
            (BETA, "Only one kind of evidence places it on this build."),
            (
                DELTA,
                "It needs 'synthetic.beta', which is not approved on this build."
            ),
        ]
    );
    assert_eq!(report.sources[0].baseline, Baseline::Saved);
    let g = goal(&next, ALPHA);
    assert_eq!(g.status, GoalStatus::Approved);
    assert_eq!(g.candidate.as_ref().unwrap().rva, Some(b.at("alpha")));
    assert_eq!(
        g.candidate.as_ref().unwrap().contract.as_deref(),
        Some("fn(this)")
    );
    let approval = g.approval.unwrap();
    assert_eq!(approval.build, b.sha);
    let from = approval.carried.unwrap();
    assert_eq!(from.approved_build, a.sha);
    assert_eq!(from.approved_reason, "Seen on the fixture");
    assert_eq!(from.from_value, a.at("alpha"));
    assert!(from.evidence.len() >= 2);
    assert!(load_from_project(&next)
        .unwrap()
        .unwrap()
        .get(BETA)
        .is_none());
    assert_eq!(std::fs::read(old.join("goals.json")).unwrap(), old_goals);

    // Again: nothing to do, nothing changes.
    let before = std::fs::read(next.join("goals.json")).unwrap();
    let again = run(&next, Some(&old), &b);
    assert_eq!(again.already_approved, [ALPHA]);
    assert_eq!(std::fs::read(next.join("goals.json")).unwrap(), before);

    // A third build remembers the decision, not the carry.
    let mut funcs = first();
    funcs.insert(1, func("third", Some("Synthetic::Third"), 0x4400_0001));
    let c = Build::new(&funcs);
    let third = tmp.path().join("third");
    index(&tmp.path().join("game"), &third, &c);
    assert_eq!(carried(&run(&third, Some(&next), &c)), [ALPHA]);
    let g = goal(&third, ALPHA);
    let from = g.approval.unwrap().carried.unwrap();
    assert_eq!((from.approved_build, from.from_build), (a.sha, b.sha));
    assert_eq!(from.approved_reason, "Seen on the fixture");
}

#[test]
fn a_project_indexed_again_gets_its_own_approvals_back() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (Build::new(&first()), second());
    let project = approved_project(tmp.path(), &a);
    assert_eq!(waiting(&project), 0);
    index(&tmp.path().join("game"), &project, &b);
    assert_eq!(waiting(&project), 3);
    // The owner puts one on hold, and works on another, before the carry.
    let (mut cat, _) = open_or_init_project(&project).unwrap();
    assert!(cat
        .goals
        .iter()
        .all(|g| g.held_approval.is_some() || !g.id.starts_with("synthetic.")));
    cat.hold_goal(DELTA, "Crashes").unwrap();
    propose(&mut cat, &b, BETA, "new", vec![code(0x2200_0001, 4)]);
    save_to_project(&project, &cat).unwrap();

    let report = run(&project, None, &b);
    assert_eq!(carried(&report), [ALPHA]);
    assert!(report.left.is_empty(), "{report:?}");
    assert_eq!(goal(&project, DELTA).status, GoalStatus::Held);
    assert_eq!(
        goal(&project, DELTA).hold_reason.as_deref(),
        Some("Crashes")
    );
    // A proposal does not lift the hold, and the carry leaves both alone.
    let beta = goal(&project, BETA);
    assert_eq!(beta.status, GoalStatus::Held);
    assert_eq!(beta.candidate.unwrap().rva, Some(b.at("new")));
    let g = goal(&project, ALPHA);
    assert_eq!(g.status, GoalStatus::Approved);
    assert!(g.held_approval.is_none() && g.hold_reason.is_none());
    // The old build's evidence stays visible, marked as old.
    assert!(g.evidence.iter().any(|e| e.stale && e.build == a.sha));
    assert_eq!(waiting(&project), 0);

    // Old evidence does not keep a carried approval out of a package.
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(["goals", "export", "--project"])
        .arg(&project)
        .arg("--exe")
        .arg(tmp.path().join("game").join("Fixture.exe"))
        .arg("--out")
        .arg(tmp.path().join("package"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_hold_or_a_lead_on_the_new_build_is_never_overruled() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (Build::new(&first()), second());
    let old = approved_project(tmp.path(), &a);
    for held in [true, false] {
        let next = tmp.path().join(if held { "held" } else { "lead" });
        index(&tmp.path().join("game"), &next, &b);
        let (mut cat, _) = open_or_init_project(&next).unwrap();
        cat.add_custom_goal(Some(ALPHA), "x", "x", None, Some(TargetKind::Function))
            .unwrap();
        propose(&mut cat, &b, ALPHA, "alpha", alpha_sigs());
        if held {
            cat.hold_goal(ALPHA, "Not this one").unwrap();
        }
        save_to_project(&next, &cat).unwrap();
        let before = goal(&next, ALPHA);
        let report = run(&next, Some(&old), &b);
        let why = if held {
            "Someone put it on hold."
        } else {
            "This build already has a candidate for it under review."
        };
        assert!(left(&report).contains(&(ALPHA, why)), "{report:?}");
        assert_eq!(goal(&next, ALPHA), before);
    }
}

#[test]
fn a_refusal_a_dry_run_and_a_skip_write_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (Build::new(&first()), second());
    let old = approved_project(tmp.path(), &a);
    let next = tmp.path().join("next");
    index(&tmp.path().join("game"), &next, &b);
    let go = |options: Options<'_>| {
        let report = carry(&next, &b.image(), &b.sha, &options).unwrap();
        let cat = load_from_project(&next).unwrap();
        assert!(cat.is_none_or(|c| c.get(ALPHA).is_none()));
        report
    };
    let report = go(Options {
        from: Some(&old),
        allow: &|goal| {
            assert_eq!(goal.candidate.as_ref().unwrap().rva, Some(b.at("alpha")));
            Err("Protected code.".into())
        },
        ..Options::default()
    });
    assert!(left(&report).contains(&(ALPHA, "Protected code.")));
    let report = go(Options {
        from: Some(&old),
        dry_run: true,
        ..Options::default()
    });
    assert_eq!(carried(&report), [ALPHA]);
    let skip = BTreeSet::from([ALPHA.to_owned()]);
    let report = go(Options {
        from: Some(&old),
        skip: &skip,
        ..Options::default()
    });
    assert!(report.carried.is_empty());
    assert!(left(&report).iter().all(|l| l.0 != ALPHA));
}

#[test]
fn without_a_saved_record_only_signatures_or_the_old_exe_can_speak() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (Build::new(&first()), second());
    let old = approved_project(tmp.path(), &a);
    std::fs::remove_file(old.join(baseline_file(&a.sha))).unwrap();
    let next = tmp.path().join("next");
    index(&tmp.path().join("game"), &next, &b);
    let go = |old_exe| {
        carry(
            &next,
            &b.image(),
            &b.sha,
            &Options {
                from: Some(&old),
                old_exe,
                dry_run: true,
                ..Options::default()
            },
        )
        .unwrap()
    };
    let report = go(None);
    assert_eq!(report.sources[0].baseline, Baseline::None);
    // Two signatures of different kinds are two roads by themselves.
    assert_eq!(carried(&report), [ALPHA]);
    assert_eq!(report.carried[0].carried.body_changed, None);
    let image = a.image();
    let report = go(Some((&image, &a.sha)));
    assert_eq!(report.sources[0].baseline, Baseline::OldExe);
    assert_eq!(report.carried[0].carried.body_changed, Some(false));

    // A damaged record is an error, not a missing one.
    std::fs::write(old.join(baseline_file(&a.sha)), b"{}").unwrap();
    let options = Options {
        from: Some(&old),
        ..Options::default()
    };
    assert!(carry(&next, &b.image(), &b.sha, &options).is_err());
}

#[test]
fn a_project_of_the_same_executable_hands_its_approvals_over_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Build::new(&first());
    let old = approved_project(tmp.path(), &a);
    let twin = tmp.path().join("twin");
    index(&tmp.path().join("game"), &twin, &a);
    let mut report = run(&twin, Some(&old), &a);
    report.copied.sort();
    assert_eq!(report.copied, [ALPHA, BETA, DELTA]);
    assert!(report.carried.is_empty() && report.left.is_empty());
    assert_eq!(goal(&twin, DELTA), goal(&old, DELTA));
}

#[test]
fn the_command_reports_and_saves_what_it_did() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (Build::new(&first()), second());
    let old = approved_project(tmp.path(), &a);
    let next = tmp.path().join("next");
    index(&tmp.path().join("game"), &next, &b);
    let exe = tmp.path().join("game").join("Fixture.exe");
    let go = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .args(["goals", "carry", "--project"])
            .arg(&next)
            .arg("--exe")
            .arg(&exe)
            .arg("--from")
            .arg(&old)
            .args(extra)
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.code(), text(out.stdout), text(out.stderr))
    };
    let (code, text, _) = go(&["--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(
        text.starts_with("1 approvals would carry over, 2 left on hold"),
        "{text}"
    );
    assert!(!next.join(REPORT_FILE).exists());
    let (code, text, err) = go(&["--json"]);
    assert_eq!(code, Some(0), "{err}");
    let report: Report = serde_json::from_str(&text).unwrap();
    assert_eq!(carried(&report), [ALPHA]);
    let saved = std::fs::read(next.join(REPORT_FILE)).unwrap();
    assert_eq!(serde_json::from_slice::<Report>(&saved).unwrap(), report);
    let (code, _, err) = go(&["--sideways"]);
    assert_ne!(code, Some(0));
    assert!(err.contains("unknown option '--sideways'"), "{err}");
}
