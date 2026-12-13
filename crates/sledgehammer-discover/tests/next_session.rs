//! Card 19: one table-driven case per row of the decision table.
use sledgehammer_discover::next_session::{recommend, Kind, Known, Policy, Stage, UserAction};

fn base() -> Known {
    Known {
        supported: false,
        unindexed_harvest: false,
        usable_harvest: true,
        credible_links: 50,
        stage: Stage::World,
        world_systems_missing: false,
        competing_roles: Vec::new(),
        pass_gains: vec![12, 3],
        blocked: None,
        covered: vec!["disk registrations".into()],
        missing: vec!["world systems".into()],
    }
}

#[test]
fn each_condition_gets_its_recommendation() {
    type Edit = fn(&mut Known);
    let table: [(&str, Edit, Kind, UserAction); 7] = [
        (
            "supported",
            |k| k.supported = true,
            Kind::AnalyzeAfterExit,
            UserAction::None,
        ),
        (
            "unindexed harvest",
            |k| k.unindexed_harvest = true,
            Kind::ImportHarvest,
            UserAction::PointAtFiles,
        ),
        (
            "few links, no harvest",
            |k| {
                k.credible_links = 2;
                k.usable_harvest = false;
                k.stage = Stage::None;
            },
            Kind::LaunchToMenu,
            UserAction::LaunchOnce,
        ),
        (
            "menu lacks world",
            |k| {
                k.stage = Stage::Menu;
                k.world_systems_missing = true;
            },
            Kind::LoadSave,
            UserAction::LaunchAndLoad,
        ),
        (
            "two roles",
            |k| k.competing_roles = vec!["reads stamina".into(), "updates HUD".into()],
            Kind::MatchedComparison,
            UserAction::TwoShortSessions,
        ),
        (
            "stalled passes",
            |k| k.pass_gains = vec![40, 0, 0],
            Kind::StopIdle,
            UserAction::NewActionOrAccept,
        ),
        (
            "blocked",
            |k| k.blocked = Some("protected archive".into()),
            Kind::ReportUnknown,
            UserAction::None,
        ),
    ];
    for (name, edit, kind, action) in table {
        let mut k = base();
        edit(&mut k);
        let r = recommend(&k, &Policy::default());
        assert_eq!((r.kind, r.user_action), (kind, action), "{name}: {r:#?}");
        assert_eq!(r.covered, k.covered, "{name}");
        assert_eq!(r.missing, k.missing, "{name}");
        assert!(!r.stop.is_empty() && !r.reason.is_empty() && !r.gap.is_empty());
        let text = serde_json::to_string(&r).unwrap().to_ascii_lowercase();
        assert!(
            !text.contains("encrypt"),
            "{name}: counts never establish a cause"
        );
    }
}

#[test]
fn competing_roles_say_what_would_favor_each() {
    let mut k = base();
    k.competing_roles = vec!["a".into(), "b".into()];
    let r = recommend(&k, &Policy::default());
    assert_eq!(r.competing.len(), 2);
    assert!(r.competing[0].starts_with("a: favored if"));
    assert!(r.observation.unwrap().contains("matched"));
}

#[test]
fn nothing_left_to_learn_asks_for_no_session() {
    let r = recommend(&base(), &Policy::default());
    assert_eq!(r.kind, Kind::AnalyzeAfterExit);
    assert!(r.observation.is_none());
}

#[test]
fn idle_menu_passes_still_ask_for_a_loaded_save() {
    let mut k = base();
    k.stage = Stage::Menu;
    k.world_systems_missing = true;
    k.pass_gains = vec![10, 0, 0];
    assert_eq!(recommend(&k, &Policy::default()).kind, Kind::LoadSave);
}
