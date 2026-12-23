//! What ties a candidate, its signatures and an approval request together: a signature has to
//! read the function the candidate names, and a request approves only the candidate it was
//! queued for.
//!
//! The project is generated: three functions with unwind data that each use a string of their
//! own; two of them read a field at the same offset of different objects.

use std::fs;
use std::path::PathBuf;

use sledgehammer_goals::approvals::{
    decide_approval_request, load_approval_queue, record_replication_attempt,
    submit_approval_request, ApprovalDecision, ApprovalRequest, ApprovalRequestKind,
    NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy, SubmitApprovalOutcome,
    SubmitApprovalRequest, APPROVALS_DIR, REQUESTS_FILE,
};
use sledgehammer_goals::attest::Attestation;
use sledgehammer_goals::goals::{
    open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
    GoalCandidate, GoalStatus, StarterPackId,
};
use sledgehammer_goals::goals_ops::synthesize_candidate_signatures;
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::project::{self, IndexOptions};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{PeImage, Rva, Signature, TargetKind};

const FUNCTION_GOAL: &str = "core.frame_tick";
const FIELD_GOAL: &str = "rpg.health_damage";
const FIELD: u32 = 0x130;

struct World {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    exe: Vec<u8>,
    build: String,
    /// Uses the string "PlayerDamage" and reads the field.
    player: u32,
    /// Uses the string "CameraShake" and reads the same offset of another object.
    camera: u32,
    /// Uses the string "MenuOpen" and reads no field.
    menu: u32,
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let mut rdata = Blob::data(section_rva(1), 0x1000);
    let unwind = rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);
    let player_text = rdata.put_cstr(0x10, "PlayerDamage");
    let camera_text = rdata.put_cstr(0x40, "CameraShake");
    let menu_text = rdata.put_cstr(0x70, "MenuOpen");

    let mut text = Blob::code(section_rva(0), 0x1000);
    let mut pdata = Blob::data(section_rva(2), 0x1000);
    let mut function = |index: usize, at: usize, frame: u8, string: u32, read: &[u8]| -> u32 {
        // sub rsp, frame / lea rcx, string / read / add rsp, frame / ret
        let start = text.put(at, &[0x48, 0x83, 0xEC, frame]);
        text.put_lea_rcx(at + 4, string);
        text.put(at + 11, read);
        text.put(at + 11 + read.len(), &[0x48, 0x83, 0xC4, frame, 0xC3]);
        pdata.put_u32(index * 12, start);
        pdata.put_u32(index * 12 + 4, start + 16 + read.len() as u32);
        pdata.put_u32(index * 12 + 8, unwind);
        start
    };
    // mov eax, [rdx+130h]
    let player = function(0, 0x100, 0x28, player_text, &[0x8B, 0x82, 0x30, 1, 0, 0]);
    // movss xmm0, [r8+130h]
    let camera_read = [0xF3, 0x41, 0x0F, 0x10, 0x80, 0x30, 1, 0, 0];
    let camera = function(1, 0x200, 0x38, camera_text, &camera_read);
    let menu = function(2, 0x300, 0x48, menu_text, &[0x33, 0xC0]);

    let exe = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, section_rva(2), 36)
        .build_file();
    let game_root = tmp.path().join("game");
    fs::create_dir_all(&game_root).unwrap();
    let exe_path = game_root.join("sample.exe");
    fs::write(&exe_path, &exe).unwrap();
    let project = tmp.path().join("project");
    let options = IndexOptions {
        exe: Some(exe_path),
        exe_only: true,
        ..IndexOptions::default()
    };
    project::index(&game_root, &project, &options).unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog.add_starter_pack(StarterPackId::RpgStarter);
    save_to_project(&project, &catalog).unwrap();
    World {
        _tmp: tmp,
        project,
        build: file_sha256(&exe),
        exe,
        player,
        camera,
        menu,
    }
}

impl World {
    fn image(&self) -> PeImage<'_> {
        PeImage::from_file_bytes(&self.exe).unwrap()
    }

    /// Where the only `lea` of `string` is.
    fn string_use(&self, string: &str) -> u32 {
        let signature = Signature::StringRef {
            string: string.into(),
            offset: 0,
            rip: None,
        };
        signature.resolve(&self.image()).unwrap().0
    }

    /// Leaves `candidate` as the goal's lead, cited at `cited`, and verifies it.
    fn lead(&self, goal: &str, candidate: GoalCandidate, cited: u32) -> Vec<String> {
        let evidence = EvidenceItem {
            id: format!("ev-{cited:x}"),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "The string and the call chain fit the goal".into(),
            source_ref: format!("fn:0x{cited:08X}"),
            build: self.build.clone(),
            project_revision: None,
            target_value: candidate.rva,
            stale: false,
            attested_by: Some(Attestation::agent("test-agent").unwrap()),
        };
        let (mut catalog, _) = open_or_init_project(&self.project).unwrap();
        catalog
            .propose_lead(goal, candidate, vec![evidence])
            .unwrap();
        let checked = catalog
            .verify_goal(goal, &self.image(), &self.build)
            .unwrap();
        save_to_project(&self.project, &catalog).unwrap();
        assert_eq!(checked.ok, checked.errors.is_empty());
        checked.errors
    }

    /// Logs an open check of the goal's candidate, so that a person may be asked about it.
    fn open_question(&self, goal: &str, function: u32) {
        record_replication_attempt(
            &self.project,
            NewReplicationAttempt {
                goal_id: goal.into(),
                strategy: ReplicationStrategy::RivalElimination,
                hypothesis: "Only the right function uses this string.".into(),
                command: "goals inspect --rva 0x1100".into(),
                outcome: ReplicationOutcome::Inconclusive,
                summary: "No rival shares an anchor with it.".into(),
                evidence_refs: vec![format!("fn:0x{function:08X}")],
                suggested_human_test: Some("Take damage and watch the value drop.".into()),
                attested_by: Attestation::agent("test-agent").unwrap(),
            },
        )
        .unwrap();
    }

    fn ask(&self, goal: &str) -> (ApprovalRequest, bool) {
        let outcome = submit_approval_request(
            &self.project,
            SubmitApprovalRequest {
                goal_id: goal.into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Please look at this lead.".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: vec!["Take damage and watch the value drop.".into()],
                requested_by: "cli".into(),
            },
        )
        .unwrap();
        match outcome {
            SubmitApprovalOutcome::Queued {
                request,
                deduplicated,
                ..
            } => (*request, deduplicated),
            SubmitApprovalOutcome::Bounced { reason, .. } => panic!("bounced: {reason}"),
        }
    }

    fn approve(&self, request: &str) -> Result<(), String> {
        let image = self.image();
        decide_approval_request(
            &self.project,
            request,
            ApprovalDecision::Approved,
            "It is the right one.",
            false,
            Some((&image, &self.build)),
            "cli",
        )
        .map(|_| ())
    }

    fn status(&self, goal: &str) -> GoalStatus {
        let (catalog, _) = open_or_init_project(&self.project).unwrap();
        catalog.get(goal).unwrap().status
    }
}

fn candidate(kind: TargetKind, rva: u32, signatures: Vec<Signature>) -> GoalCandidate {
    GoalCandidate {
        kind,
        rva: Some(rva),
        fn_rva: None,
        signatures,
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: Vec::new(),
        counterevidence: Some("The camera function has no path from a damage event.".into()),
    }
}

fn field(w: &World, function: u32, read_in: u32) -> GoalCandidate {
    let signatures = synthesize_candidate_signatures(
        &w.image(),
        None,
        TargetKind::FieldOffset,
        FIELD,
        Some(read_in),
        &[],
        &[],
    )
    .unwrap();
    GoalCandidate {
        fn_rva: Some(function),
        ..candidate(TargetKind::FieldOffset, FIELD, signatures)
    }
}

#[test]
fn a_string_of_another_function_is_not_repaired_into_a_signature() {
    let w = world();
    let given = [Signature::StringRef {
        string: "CameraShake".into(),
        offset: 0,
        rip: None,
    }];
    let signatures = synthesize_candidate_signatures(
        &w.image(),
        None,
        TargetKind::Function,
        w.player,
        None,
        &[],
        &given,
    )
    .unwrap();
    assert!(
        !signatures
            .iter()
            .any(|s| matches!(s, Signature::StringRef { .. })),
        "the camera's string does not find the player function: {signatures:?}"
    );

    // The function's own string still gets its offset.
    let own = [Signature::StringRef {
        string: "PlayerDamage".into(),
        offset: 0,
        rip: None,
    }];
    let signatures = synthesize_candidate_signatures(
        &w.image(),
        None,
        TargetKind::Function,
        w.player,
        None,
        &[],
        &own,
    )
    .unwrap();
    assert!(signatures.contains(&Signature::StringRef {
        string: "PlayerDamage".into(),
        offset: -4,
        rip: None,
    }));
}

#[test]
fn a_signature_that_crosses_into_another_function_does_not_verify() {
    let w = world();
    let distance = i64::from(w.player) - i64::from(w.string_use("CameraShake"));
    let crossing = Signature::StringRef {
        string: "CameraShake".into(),
        offset: i32::try_from(distance).unwrap(),
        rip: None,
    };
    assert_eq!(crossing.resolve(&w.image()), Ok(Rva(w.player)));
    let errors = w.lead(
        FUNCTION_GOAL,
        candidate(TargetKind::Function, w.player, vec![crossing]),
        w.player,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("another function"), "{errors:?}");
}

#[test]
fn a_field_signature_must_read_the_function_the_field_was_seen_in() {
    let w = world();
    let errors = w.lead(FIELD_GOAL, field(&w, w.player, w.player), w.player);
    assert_eq!(errors, Vec::<String>::new());

    // The camera reads the same offset, of another object.
    let errors = w.lead(FIELD_GOAL, field(&w, w.player, w.camera), w.player);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("none of the signatures"), "{errors:?}");
}

#[test]
fn field_signatures_are_not_made_from_another_cited_function() {
    let w = world();
    let cited = EvidenceItem {
        id: "ev-camera".into(),
        kind: EvidenceKind::StaticAnchor,
        stance: EvidenceStance::Supporting,
        summary: "Ruled out: this one belongs to the camera".into(),
        source_ref: format!("fn:0x{:08X}", w.camera),
        build: w.build.clone(),
        project_revision: None,
        target_value: None,
        stale: false,
        attested_by: None,
    };
    let made = synthesize_candidate_signatures(
        &w.image(),
        None,
        TargetKind::FieldOffset,
        FIELD,
        Some(w.menu),
        &[cited],
        &[],
    );
    assert!(made.is_err(), "the menu reads no such field: {made:?}");
}

#[test]
fn a_request_does_not_approve_a_field_found_in_another_function_since() {
    let w = world();
    w.lead(FIELD_GOAL, field(&w, w.player, w.player), w.player);
    w.open_question(FIELD_GOAL, w.player);
    let (first, _) = w.ask(FIELD_GOAL);

    // The offset stays the same, but the lead now names the camera's object.
    w.lead(FIELD_GOAL, field(&w, w.camera, w.camera), w.camera);
    let err = w.approve(&first.id).unwrap_err();
    assert!(err.contains("changed since request"), "{err}");
    assert_ne!(w.status(FIELD_GOAL), GoalStatus::Approved);

    // Asking again queues the new candidate instead of returning the old request.
    w.open_question(FIELD_GOAL, w.camera);
    let (second, deduplicated) = w.ask(FIELD_GOAL);
    assert!(!deduplicated);
    assert_ne!(second.id, first.id);
    w.approve(&second.id).unwrap();
    assert_eq!(w.status(FIELD_GOAL), GoalStatus::Approved);
}

#[test]
fn a_request_does_not_approve_a_contract_written_since() {
    let w = world();
    let signatures = synthesize_candidate_signatures(
        &w.image(),
        None,
        TargetKind::Function,
        w.player,
        None,
        &[],
        &[],
    )
    .unwrap();
    let lead = GoalCandidate {
        contract: Some("fn(this, f32)".into()),
        ..candidate(TargetKind::Function, w.player, signatures)
    };
    w.lead(FUNCTION_GOAL, lead.clone(), w.player);
    w.open_question(FUNCTION_GOAL, w.player);
    let (request, _) = w.ask(FUNCTION_GOAL);

    let rewritten = GoalCandidate {
        contract: Some("fn(this, i32, i32) -> bool".into()),
        ..lead.clone()
    };
    w.lead(FUNCTION_GOAL, rewritten, w.player);
    let err = w.approve(&request.id).unwrap_err();
    assert!(err.contains("changed since request"), "{err}");

    // One more way to find the same function leaves the request as it is.
    let mut more = lead;
    more.signatures.push(Signature::StringRef {
        string: "PlayerDamage".into(),
        offset: -4,
        rip: None,
    });
    w.lead(FUNCTION_GOAL, more, w.player);
    w.approve(&request.id).unwrap();
}

#[test]
fn a_request_queued_before_the_binding_was_recorded_still_works() {
    let w = world();
    w.lead(FIELD_GOAL, field(&w, w.player, w.player), w.player);
    w.open_question(FIELD_GOAL, w.player);
    let (request, _) = w.ask(FIELD_GOAL);
    let path = w.project.join(APPROVALS_DIR).join(REQUESTS_FILE);
    let mut row: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&path).unwrap().trim()).unwrap();
    row.as_object_mut().unwrap().remove("candidate_binding");
    fs::write(&path, format!("{row}\n")).unwrap();

    let queue = load_approval_queue(&w.project).unwrap();
    assert_eq!(queue.counts.pending_needs_decision, 1);
    w.approve(&request.id).unwrap();
    assert_eq!(w.status(FIELD_GOAL), GoalStatus::Approved);
}
