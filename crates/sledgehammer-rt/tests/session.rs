//! Integration tests for [`RuntimeSession`] end-to-end boot, O(1) verification,
//! atomic capability-domain quarantine, ICF hook policy mapping, and patch-ledger snapshots.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use sledgehammer_abi::ShStatus;
use sledgehammer_hook::{
    guarded_create, patch_ledger, HookBackend, HookError, HookErrorKind, HookMechanism, PatchState,
};
use sledgehammer_rt::{RuntimeSession, RuntimeSessionError};
use sledgehammer_scan::testing::{sample_game, sample_table_json, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::{
    Anchor, AnchorTable, BuildEntry, BytePattern, HookPreference, PeImage, RuntimeTable, Rva,
    Signature, TargetKind,
};

const BUILD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct NoopHookBackend {
    create_calls: AtomicUsize,
}

impl NoopHookBackend {
    fn new() -> Self {
        Self {
            create_calls: AtomicUsize::new(0),
        }
    }
}

impl HookBackend for NoopHookBackend {
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError> {
        self.create_calls.fetch_add(1, Ordering::AcqRel);
        Ok(target ^ detour)
    }

    fn enable(&self, _target: usize) -> Result<(), HookError> {
        Ok(())
    }

    fn disable(&self, _target: usize) -> Result<(), HookError> {
        Ok(())
    }
}

fn build_fixture() -> (Vec<u8>, AnchorTable, Vec<(&'static str, u32)>) {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();

    let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();

    // Healthy domain "world": `world.spawn_item` (inline-safe) + `world.player_singleton`.
    table.anchors.get_mut("world.spawn_item").unwrap().domain = Some("world".into());
    table
        .anchors
        .get_mut("world.player_singleton")
        .unwrap()
        .domain = Some("world".into());

    // Healthy ICF-shared entries in "hooks" domain.
    let get_health = table.anchors.get_mut("player.get_health").unwrap();
    get_health.domain = Some("hooks".into());
    get_health.icf_shared = true;
    get_health.hook_mechanism = Some(HookPreference::IntraFuncCallSite);

    let on_hit = table.anchors.get_mut("player.on_hit").unwrap();
    on_hit.domain = Some("hooks".into());
    on_hit.icf_shared = true;
    on_hit.hook_mechanism = Some(HookPreference::RdataVtableSlot);

    // Broken domain "combat": `player.apply_damage` resolves, but `combat.missing` fails.
    table.anchors.get_mut("player.apply_damage").unwrap().domain = Some("combat".into());
    table.anchors.insert(
        "combat.missing".into(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("0F 0B 0F 0B 0F 0B").unwrap(),
                offset: 0,
                rip: None,
            }],
        )
        .with_domain("combat"),
    );

    // Unmapped entry without a domain.
    table.anchors.insert(
        "misc.unmapped".into(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("0F 0B 0F 0B 0F 0B").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 4,
            }],
        ),
    );

    // Valid resolved FieldOffset entry in a healthy domain.
    table.anchors.insert(
        "player.health_offset".into(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 81 ?? ?? ?? ?? C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 4,
            }],
        )
        .with_domain("world"),
    );

    // Data anchor erroneously tagged with IntraFuncCallSite vs valid RdataVtableSlot.
    table.anchors.insert(
        "data.bad_callsite".into(),
        Anchor::new(
            TargetKind::Data,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 48 8B 05").unwrap(),
                offset: 4,
                rip: Some(sledgehammer_scan::RipOperand {
                    disp_at: 3,
                    insn_len: 7,
                }),
            }],
        )
        .with_hook_mechanism(HookPreference::IntraFuncCallSite),
    );
    table.anchors.insert(
        "data.vtable_slot".into(),
        Anchor::new(
            TargetKind::Data,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 48 8B 05").unwrap(),
                offset: 4,
                rip: Some(sledgehammer_scan::RipOperand {
                    disp_at: 3,
                    insn_len: 7,
                }),
            }],
        )
        .with_hook_mechanism(HookPreference::RdataVtableSlot),
    );

    let mut build = BuildEntry::default();
    for (id, rva) in &game.expected {
        build.offsets.insert((*id).to_owned(), Rva(*rva));
    }
    let data_rva = game
        .expected
        .iter()
        .find(|(id, _)| *id == "world.player_singleton")
        .unwrap()
        .1;
    build
        .offsets
        .insert("player.health_offset".into(), Rva(0x130));
    build
        .offsets
        .insert("data.bad_callsite".into(), Rva(data_rva));
    build
        .offsets
        .insert("data.vtable_slot".into(), Rva(data_rva));
    table.builds.insert(BUILD_SHA.into(), build);
    table.validate().unwrap();

    (bytes, table, game.expected)
}

#[test]
fn session_resolves_healthy_quarantines_broken_and_enforces_icf_policies() {
    let (bytes, anchor_table, expected) = build_fixture();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let rt = RuntimeTable::compile(&anchor_table, BUILD_SHA, &image, 12).unwrap();

    // Build mismatch fails cleanly before constructing a session.
    let mismatch = RuntimeSession::from_runtime_table(
        rt.clone(),
        OTHER_SHA,
        &image,
        DEFAULT_IMAGE_BASE as usize,
    )
    .unwrap_err();
    assert!(matches!(
        mismatch,
        RuntimeSessionError::BuildMismatch { .. }
    ));
    assert_eq!(mismatch.status(), ShStatus::NotFound);

    // Boot session with matching build SHA-256.
    let session = RuntimeSession::from_runtime_table(
        rt.clone(),
        BUILD_SHA,
        &image,
        DEFAULT_IMAGE_BASE as usize,
    )
    .expect("runtime session boot");
    assert_eq!(session.exe_sha256(), BUILD_SHA);
    assert_eq!(session.image_base(), DEFAULT_IMAGE_BASE as usize);

    // Zero image_base refuses VA calculations cleanly while keeping RVA lookups working.
    let zero_base_session =
        RuntimeSession::from_runtime_table(rt, BUILD_SHA, &image, 0).expect("zero base session");
    assert!(zero_base_session.resolve_rva("world.spawn_item").is_ok());
    assert_eq!(
        zero_base_session.resolve_va("world.spawn_item"),
        Err(ShStatus::InvalidArgument)
    );
    assert_eq!(
        zero_base_session.hook_policy_for("world.spawn_item"),
        Err(ShStatus::InvalidArgument)
    );

    // Healthy domain returns Ok(rva) / Ok(va).
    let spawn_rva = expected
        .iter()
        .find(|(id, _)| *id == "world.spawn_item")
        .unwrap()
        .1;
    assert_eq!(session.domain_status("world"), ShStatus::Ok);
    assert_eq!(session.domain_status("hooks"), ShStatus::Ok);
    assert_eq!(session.resolve_rva("world.spawn_item"), Ok(Rva(spawn_rva)));
    assert_eq!(
        session.resolve_va("world.spawn_item"),
        Ok(DEFAULT_IMAGE_BASE as usize + spawn_rva as usize)
    );

    // Broken domain "combat" quarantines ALL entries in "combat", even `player.apply_damage`.
    assert_eq!(session.domain_status("combat"), ShStatus::DomainQuarantined);
    assert!(session.domain_quarantine().is_quarantined("combat"));
    assert_eq!(
        session.domain_quarantine().failed_ids("combat"),
        Some(&["combat.missing".to_owned()][..])
    );
    assert_eq!(
        session.resolve_rva("player.apply_damage"),
        Err(ShStatus::DomainQuarantined)
    );
    assert_eq!(
        session.resolve_va("player.apply_damage"),
        Err(ShStatus::DomainQuarantined)
    );
    assert_eq!(
        session.resolve_rva("combat.missing"),
        Err(ShStatus::DomainQuarantined)
    );
    assert_eq!(
        session.hook_policy_for("player.apply_damage"),
        Err(ShStatus::DomainQuarantined)
    );

    // Unmapped entry without a domain and unknown IDs return Err(ShStatus::NotFound).
    assert_eq!(
        session.resolve_rva("misc.unmapped"),
        Err(ShStatus::NotFound)
    );
    assert_eq!(
        session.resolve_rva("does.not.exist"),
        Err(ShStatus::NotFound)
    );

    // Valid FieldOffset resolves via `resolve_rva` but is rejected by `resolve_va` and `hook_policy_for`.
    assert_eq!(session.resolve_rva("player.health_offset"), Ok(Rva(0x130)));
    assert_eq!(
        session.resolve_va("player.health_offset"),
        Err(ShStatus::InvalidArgument)
    );
    assert_eq!(
        session.hook_policy_for("player.health_offset"),
        Err(ShStatus::InvalidArgument)
    );

    // Data entries only permit vtable hook mechanisms (`IntraFuncCallSite` / `None` fail closed).
    assert_eq!(
        session.hook_policy_for("world.player_singleton"),
        Err(ShStatus::InvalidArgument)
    );
    assert_eq!(
        session.hook_policy_for("data.bad_callsite"),
        Err(ShStatus::InvalidArgument)
    );
    let (_, data_vt_mech, _) = session.hook_policy_for("data.vtable_slot").unwrap();
    assert_eq!(data_vt_mech, HookMechanism::RdataVtableSlot { slot: 0 });

    // Normal function returns InlinePrologue and passes `guarded_create`.
    let backend = NoopHookBackend::new();
    let (spawn_va, spawn_mech, spawn_policy) = session.hook_policy_for("world.spawn_item").unwrap();
    assert_eq!(spawn_va, DEFAULT_IMAGE_BASE as usize + spawn_rva as usize);
    assert_eq!(spawn_mech, HookMechanism::InlinePrologue);
    assert!(!spawn_policy.icf_shared);
    assert!(guarded_create(&backend, spawn_va, 0x7FFA_1000, spawn_policy).is_ok());
    assert_eq!(backend.create_calls.load(Ordering::Acquire), 1);

    // ICF-shared entries return IntraFuncCallSite / RdataVtableSlot and hard-block `guarded_create`.
    let health_rva = expected
        .iter()
        .find(|(id, _)| *id == "player.get_health")
        .unwrap()
        .1;
    let (health_va, health_mech, health_policy) =
        session.hook_policy_for("player.get_health").unwrap();
    assert_eq!(health_va, DEFAULT_IMAGE_BASE as usize + health_rva as usize);
    assert_eq!(
        health_mech,
        HookMechanism::IntraFuncCallSite {
            call_rva: health_rva
        }
    );
    assert!(health_policy.icf_shared);
    assert!(!health_policy.allow_inline_on_icf);
    let err = guarded_create(&backend, health_va, 0x7FFA_2000, health_policy).unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::IcfSharedTarget);
    assert_eq!(backend.create_calls.load(Ordering::Acquire), 1);

    let on_hit_rva = expected
        .iter()
        .find(|(id, _)| *id == "player.on_hit")
        .unwrap()
        .1;
    let (on_hit_va, on_hit_mech, on_hit_policy) = session.hook_policy_for("player.on_hit").unwrap();
    assert_eq!(on_hit_va, DEFAULT_IMAGE_BASE as usize + on_hit_rva as usize);
    assert_eq!(on_hit_mech, HookMechanism::RdataVtableSlot { slot: 0 });
    assert!(on_hit_policy.icf_shared);
    let err = guarded_create(&backend, on_hit_va, 0x7FFA_3000, on_hit_policy).unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::IcfSharedTarget);
    assert_eq!(backend.create_calls.load(Ordering::Acquire), 1);
}

#[test]
fn mutated_prologue_quarantines_domain_automatically() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();

    let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    table.anchors.get_mut("player.apply_damage").unwrap().domain = Some("combat".into());
    table.anchors.get_mut("player.get_health").unwrap().domain = Some("combat".into());
    table.anchors.get_mut("world.spawn_item").unwrap().domain = Some("world".into());

    let mut build = BuildEntry::default();
    for (id, rva) in &game.expected {
        build.offsets.insert((*id).to_owned(), Rva(*rva));
    }
    table.builds.insert(BUILD_SHA.into(), build);

    let rt = RuntimeTable::compile(&table, BUILD_SHA, &image, 12).unwrap();

    // Mutate one byte inside `player.apply_damage` prologue in the loaded image.
    let apply_rva = game.expected[0].1;
    let text_sec = image.sections()[0].clone();
    let file_off = text_sec.raw_offset as usize + (apply_rva - text_sec.virtual_address) as usize;
    let mut mutated_bytes = bytes;
    mutated_bytes[file_off + 1] ^= 0xFF;
    let mutated_image = PeImage::from_file_bytes(&mutated_bytes).unwrap();

    let session = RuntimeSession::from_runtime_table(
        rt,
        BUILD_SHA,
        &mutated_image,
        DEFAULT_IMAGE_BASE as usize,
    )
    .expect("session boots with mutated image");

    // Mutated prologue failed O(1) check, automatically quarantining entire "combat" domain.
    assert_eq!(session.domain_status("combat"), ShStatus::DomainQuarantined);
    assert_eq!(
        session.domain_quarantine().failed_ids("combat"),
        Some(&["player.apply_damage".to_owned()][..])
    );
    assert_eq!(
        session.resolve_va("player.apply_damage"),
        Err(ShStatus::DomainQuarantined)
    );
    assert_eq!(
        session.resolve_va("player.get_health"),
        Err(ShStatus::DomainQuarantined)
    );

    // Unrelated "world" domain stays completely healthy!
    assert_eq!(session.domain_status("world"), ShStatus::Ok);
    assert!(session.resolve_va("world.spawn_item").is_ok());
}

#[test]
fn patch_ledger_snapshot_json_emits_valid_schema_and_publishes_to_crashwatch() {
    let (bytes, anchor_table, expected) = build_fixture();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let rt = RuntimeTable::compile(&anchor_table, BUILD_SHA, &image, 12).unwrap();
    let base = DEFAULT_IMAGE_BASE as usize;
    let session = RuntimeSession::from_runtime_table(rt, BUILD_SHA, &image, base).unwrap();

    let call_rva = expected
        .iter()
        .find(|(id, _)| *id == "player.get_health")
        .unwrap()
        .1;
    let call_va = base + call_rva as usize;
    patch_ledger().record(
        call_va,
        HookMechanism::IntraFuncCallSite { call_rva },
        4,
        PatchState::Enabled,
    );

    let json = session.patch_ledger_snapshot_json();
    let parsed: Value = serde_json::from_str(&json).expect("valid patch-ledger JSON");
    assert_eq!(parsed["schema"], "sledgehammer.patch-ledger/1");
    assert_eq!(parsed["module_base"], format!("0x{base:x}"));
    assert!(parsed["active_text_patches"].as_u64().unwrap() >= 1);

    let entries = parsed["entries"].as_array().expect("entries array");
    let found = entries
        .iter()
        .find(|e| e["target_va"] == format!("0x{call_va:x}"))
        .expect("recorded entry in snapshot");
    assert_eq!(found["target_rva"], format!("0x{call_rva:x}"));
    assert_eq!(found["mechanism"], "intra_func_call_site");
    assert_eq!(found["call_rva"], format!("0x{call_rva:x}"));
    assert_eq!(found["modifies_text"], true);
    assert_eq!(found["patch_len"], 4);
    assert_eq!(found["state"], "enabled");

    #[cfg(windows)]
    {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sledgehammer_seh::crashwatch::Config::new(dir.path());
        cfg.name = "ShSessionTest";
        cfg.watcher_exe = "nonexistent-watcher.exe";
        let crash_session = sledgehammer_seh::crashwatch::Session::start(&cfg).unwrap();
        session
            .publish_patch_ledger_snapshot(&crash_session)
            .expect("publish patched_rvas.json snapshot");
    }
}
