//! The mission file is strict: unknown keys, bad words and placeholders are errors.

use std::path::PathBuf;

use sledgehammer_autopilot::mission::{
    template, Backend, Consent, GoalSource, Mission, SyncMode, MISSION_SCHEMA,
};

const BASE: &str = "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = \"game/Game.exe\"\nproject = \"project\"\n";

/// An absolute folder on every platform (nothing is created there).
fn base() -> PathBuf {
    std::env::temp_dir().join("mission-tests").join("base")
}

fn parse(extra: &str) -> Result<Mission, String> {
    Mission::parse(format!("{BASE}{extra}").as_bytes(), &base())
}

#[test]
fn defaults_are_the_safe_ones() {
    let m = parse("").unwrap();
    assert_eq!(m.schema, MISSION_SCHEMA);
    assert_eq!(m.game.exe, base().join("game").join("Game.exe"));
    assert_eq!(m.game.project, base().join("project"));
    assert_eq!(m.live.consent, Consent::Never);
    assert_eq!(m.model.backend, Backend::None);
    assert!(m.settings.model_usd.abs() < f64::EPSILON);
    assert!(m.settings.save_backup);
    assert!(!m.settings.input_pause);
    assert!(m.settings.redact);
    assert_eq!(m.package.sync, SyncMode::Preview);
    assert!(!m.package.push_branch);
    assert_eq!(
        m.goals.sources,
        vec![GoalSource::StarterPack, GoalSource::EnginePack]
    );
    assert_eq!(m.goals.starter_packs, vec!["core_framework".to_owned()]);
    assert_eq!(m.install_root(), base().join("game"));
}

#[test]
fn every_section_parses() {
    let m = parse(
        "framework = \"../fw\"\nprofile = \"main-game\"\ninstall = \"game\"\n\
         [goals]\nsources = [\"framework_wish\", \"starter_pack\"]\nstarter_packs = [\"rpg_starter\", \"jackpot\"]\nbreadth = true\n\
         [live]\nconsent = \"standing\"\nquiet_hours = \"01:00-07:00\"\n\
         [model]\nbackend = \"claude-code\"\nlead = \"claude-opus-5-5\"\n\
         [settings]\nmodel_usd = 12.5\nsave_backup = false\ninput_pause = true\nredact = false\n\
         [package]\nsync = \"apply-local\"\npush_branch = true\n",
    )
    .unwrap();
    let fw = base().parent().unwrap().join("fw");
    assert_eq!(m.game.framework.as_deref(), Some(fw.as_path()));
    assert_eq!(m.live.consent, Consent::Standing);
    assert_eq!(m.model.backend, Backend::ClaudeCode);
    assert!((m.settings.model_usd - 12.5).abs() < f64::EPSILON);
    assert_eq!(m.package.sync, SyncMode::ApplyLocal);
    assert_eq!(m.goals.starter_packs, vec!["rpg_starter", "jackpot"]);

    // The run's copy parses back to the same mission.
    let copy = m.to_toml().unwrap();
    let back = Mission::parse(copy.as_bytes(), &std::env::temp_dir()).unwrap();
    assert_eq!(back, m);
}

#[test]
fn api_and_local_backends_parse() {
    for b in ["api", "local"] {
        let m = parse(&format!("[model]\nbackend = \"{b}\"\n")).unwrap();
        assert!(!m.model.backend.is_built(), "{b}");
    }
}

#[test]
fn strictness() {
    for (extra, why) in [
        ("surprise = 1\n", "unknown key in [game]"),
        ("[extra]\nx = 1\n", "unknown section"),
        ("[live]\nconsent = \"always\"\n", "unknown consent"),
        ("[model]\nbackend = \"gpt\"\n", "unknown backend"),
        ("[package]\nsync = \"push\"\n", "unknown sync"),
        ("[settings]\nmodel_usd = -1\n", "negative cap"),
        ("[settings]\nmodel_usd = nan\n", "NaN cap"),
        ("[settings]\nmodel_usd = \"5\"\n", "cap as a string"),
        (
            "[live]\nconsent = \"standing\"\n",
            "standing without quiet hours",
        ),
        (
            "[live]\nconsent = \"ask\"\nquiet_hours = \"1-7\"\n",
            "bad quiet hours",
        ),
        (
            "[goals]\nsources = [\"framework_wish\"]\n",
            "framework source without a framework",
        ),
        ("[goals]\nsources = []\n", "no sources"),
        (
            "[goals]\nsources = [\"engine_pack\", \"engine_pack\"]\n",
            "duplicate source",
        ),
        (
            "[goals]\nstarter_packs = [\"everything\"]\n",
            "unknown starter pack",
        ),
        ("profile = \"main\"\n", "profile without a framework"),
        ("[model]\nlead = \"\"\n", "empty model id"),
    ] {
        assert!(parse(extra).is_err(), "accepted {why}: {extra}");
    }
    let wrong_schema =
        "schema = \"sledgehammer.autopilot-mission/2\"\n[game]\nexe = \"a.exe\"\nproject = \"p\"\n";
    assert!(Mission::parse(wrong_schema.as_bytes(), &base()).is_err());
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(BASE.as_bytes());
    assert!(Mission::parse(&bom, &base()).is_err());
    assert!(Mission::parse(b"not toml at all [", &base()).is_err());
    let missing = "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = \"a.exe\"\n";
    assert!(Mission::parse(missing.as_bytes(), &base()).is_err());
}

#[test]
fn the_template_is_refused_until_its_placeholders_are_filled() {
    let blank = template(None, None, None, None);
    let err = Mission::parse(blank.as_bytes(), &base()).unwrap_err();
    assert!(err.contains("placeholder"), "{err}");

    let filled = template(Some("C:/Games/X/x.exe"), Some("D:/sh/x"), None, None);
    let m = Mission::parse(filled.as_bytes(), &base()).unwrap();
    assert_eq!(m.model.backend, Backend::ClaudeCode);
    assert_eq!(m.live.consent, Consent::Never);

    let with_framework = template(Some("x.exe"), Some("p"), Some("../fw"), Some("main"));
    let m = Mission::parse(with_framework.as_bytes(), &base()).unwrap();
    assert_eq!(m.game.profile.as_deref(), Some("main"));
    assert!(m.goals.sources.contains(&GoalSource::FrameworkWish));
}

#[test]
fn the_model_runner_keys_have_defaults_and_limits() {
    let m = parse("").unwrap();
    assert_eq!(m.model.claude, None);
    assert_eq!(m.model.session_seconds, 8 * 60 * 60);
    assert_eq!(m.model.max_sessions, 40);

    let m =
        parse("[model]\nclaude = \"tools/claude.cmd\"\nsession_seconds = 90\nmax_sessions = 3\n")
            .unwrap();
    assert_eq!(m.model.claude.as_deref(), Some("tools/claude.cmd"));
    assert_eq!((m.model.session_seconds, m.model.max_sessions), (90, 3));
    let copy = m.to_toml().unwrap();
    assert_eq!(
        Mission::parse(copy.as_bytes(), &std::env::temp_dir()).unwrap(),
        m
    );

    for bad in [
        "[model]\nsession_seconds = 0\n",
        "[model]\nsession_seconds = 99999999\n",
        "[model]\nmax_sessions = 0\n",
        "[model]\nclaude = \"\"\n",
        "[model]\nclaude = 3\n",
    ] {
        assert!(parse(bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn effort_is_optional_and_only_the_five_levels_parse() {
    assert_eq!(parse("").unwrap().model.effort, None);
    for level in ["low", "medium", "high", "xhigh", "max"] {
        let m = parse(&format!("[model]\neffort = \"{level}\"\n")).unwrap();
        assert_eq!(m.model.effort.unwrap().as_str(), level);
        let copy = m.to_toml().unwrap();
        assert!(copy.contains(&format!("effort = \"{level}\"")), "{copy}");
        assert_eq!(
            Mission::parse(copy.as_bytes(), &std::env::temp_dir()).unwrap(),
            m
        );
    }
    for bad in [
        "[model]\neffort = \"\"\n",
        "[model]\neffort = \"Low\"\n",
        "[model]\neffort = \"ultra\"\n",
        "[model]\neffort = 3\n",
    ] {
        assert!(parse(bad).is_err(), "accepted {bad}");
    }
}
