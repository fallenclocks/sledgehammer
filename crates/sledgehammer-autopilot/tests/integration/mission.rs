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
fn absolute_folder_guids_round_trip_literally_without_accepting_unknown_tokens() {
    use sledgehammer_autopilot::saves::{expand, KnownFolders};
    let guid = "{01234567-89AB-cdef-0123-456789abcdef}";
    let base = base().join(format!("package.{guid}"));
    let text = format!("{BASE}[live]\nsave_dirs = ['saves']\n");
    let first = Mission::parse(text.as_bytes(), &base).unwrap();
    let reloaded = Mission::parse(first.to_toml().unwrap().as_bytes(), &base).unwrap();
    assert_eq!(reloaded.live.save_dirs, first.live.save_dirs);
    let resolve = |entry: &str| expand(entry, &KnownFolders::default(), &|_| None, &base);
    assert_eq!(
        resolve(&reloaded.live.save_dirs[0]).unwrap(),
        base.join("saves")
    );
    for bad in [
        "{NotAFolder}",
        "{01234567-89ab-cdef-0123-456789abcdez}",
        "{0123456789abcdef0123456789abcdef}",
        "{01234567-89ab-cdef-0123-456789abcdef",
        "{01234567-89ab-cdef-0123-456789abcdef}{Other}",
    ] {
        let path = format!("C:/game/{bad}/saves");
        let text = format!("{BASE}[live]\nsave_dirs = ['{path}']\n");
        assert!(Mission::parse(text.as_bytes(), &base).is_err(), "{path}");
        assert!(resolve(&path).is_err(), "{path}");
    }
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
    assert!(!m.settings.skip_auto_decompile);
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
         [live]\nconsent = \"standing\"\nquiet_hours = \"01:00-07:00\"\nselftest = \"../selftest\"\n\
         game_profile = \"rdr2\"\ndirections = \"directions.json\"\n\
         save_dirs = [\"{Documents}\\\\Rockstar Games\\\\Red Dead Redemption 2\\\\Profiles\", \"saves\"]\n\
         session_minutes = 30\nask_wait_seconds = 120\nboot_seconds = 200\n\
         [model]\nbackend = \"claude-code\"\nlead = \"claude-opus-5-5\"\n\
         [settings]\nmodel_usd = 12.5\nsave_backup = false\ninput_pause = true\nredact = false\n\
         [package]\nsync = \"apply-local\"\npush_branch = true\n",
    )
    .unwrap();
    let fw = base().parent().unwrap().join("fw");
    assert_eq!(m.game.framework.as_deref(), Some(fw.as_path()));
    assert_eq!(m.live.consent, Consent::Standing);
    assert_eq!(
        m.live.selftest.as_deref(),
        Some(base().parent().unwrap().join("selftest").as_path())
    );
    assert_eq!(m.live.game_profile.as_deref(), Some("rdr2"));
    assert_eq!(
        m.live.directions.as_deref(),
        Some(base().join("directions.json").as_path())
    );
    assert_eq!(
        m.live.save_dirs,
        vec![
            r"{Documents}\Rockstar Games\Red Dead Redemption 2\Profiles".to_owned(),
            base().join("saves").to_str().unwrap().to_owned(),
        ]
    );
    assert_eq!(
        (
            m.live.session_minutes,
            m.live.ask_wait_seconds,
            m.live.boot_seconds
        ),
        (30, 120, 200)
    );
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

#[test]
fn live_play_needs_a_way_to_start_the_game_and_its_save_folders() {
    // Defaults: nothing to start, the session numbers of the order.
    let m = parse("").unwrap();
    assert!(!m.live.may_launch());
    assert_eq!(
        (
            m.live.session_minutes,
            m.live.ask_wait_seconds,
            m.live.boot_seconds
        ),
        (20, 600, 300)
    );
    assert!(m.live.save_dirs.is_empty());

    // ask and standing need a launcher or the self-test, and save folders while
    // save_backup is on.
    let err = parse("[live]\nconsent = \"ask\"\n").unwrap_err();
    assert!(
        err.contains("selftest") && err.contains("launcher"),
        "{err}"
    );
    let err = parse("[live]\nconsent = \"ask\"\nlauncher = \"go.exe\"\n").unwrap_err();
    assert!(
        err.contains("save_dirs") && err.contains("save_backup = false"),
        "{err}"
    );
    let m = parse(
        "[live]\nconsent = \"ask\"\nlauncher = \"go.exe\"\n[settings]\nsave_backup = false\n",
    )
    .unwrap();
    assert!(m.live.may_launch());
    assert_eq!(
        m.live.launcher.as_deref(),
        Some(base().join("go.exe").as_path())
    );
    let m = parse(
        "[live]\nconsent = \"ask\"\nselftest = \"st\"\ngame_profile = \"cyberpunk\"\n\
         save_dirs = [\"{SavedGames}/CD Projekt Red/Cyberpunk 2077\", \"%APPDATA%/Game\", \"{GameDir}/saves\"]\n",
    )
    .unwrap();
    assert_eq!(
        m.live.selftest.as_deref(),
        Some(base().join("st").as_path())
    );
    assert_eq!(m.live.save_dirs.len(), 3);
    // A .psd1 profile is resolved against the mission's folder.
    let m = parse(
        "[live]\nconsent = \"ask\"\nselftest = \"st\"\ngame_profile = \"profiles/mine.psd1\"\n[settings]\nsave_backup = false\n",
    )
    .unwrap();
    assert_eq!(
        m.live.game_profile.as_deref(),
        base().join("profiles").join("mine.psd1").to_str()
    );

    let ok = "[live]\nconsent = \"ask\"\nlauncher = \"go.exe\"\n";
    for (extra, why) in [
        (
            "[live]\nselftest = \"st\"\n",
            "selftest without game_profile",
        ),
        (
            "[live]\nselftest = \"st\"\ngame_profile = \"cyberpunk\"\nlauncher = \"go.exe\"\n",
            "selftest and launcher",
        ),
        ("[live]\ngame_profile = \"forza\"\n", "unknown game profile"),
        ("[live]\nlauncher = \"<program>\"\n", "launcher placeholder"),
        ("[live]\nlauncher = \"\"\n", "empty launcher"),
        ("[live]\ndirections = \"  \"\n", "empty directions"),
        ("[live]\nsession_minutes = 0\n", "no minutes"),
        ("[live]\nsession_minutes = 241\n", "too many minutes"),
        ("[live]\nask_wait_seconds = 0\n", "no wait"),
        ("[live]\nboot_seconds = 0\n", "no boot time"),
        ("[live]\nboot_seconds = 3601\n", "too long a boot"),
        (
            "[live]\nsave_dirs = [\"<save folder>\"]\n",
            "save placeholder",
        ),
        (
            "[live]\nsave_dirs = [\"TODO: find it\"]\n",
            "TODO save folder",
        ),
        (
            "[live]\nsave_dirs = [\"{Desktop}/x\"]\n",
            "unknown save placeholder",
        ),
        (
            "[live]\nsave_dirs = [\"saves/{GameDir}\"]\n",
            "placeholder inside",
        ),
        ("[live]\nsave_dirs = [\"\"]\n", "empty save folder"),
        (
            "[live]\nsave_dirs = [\"a\", \"a\"]\n",
            "the same folder twice",
        ),
        ("[live]\nsurprise = true\n", "unknown live key"),
    ] {
        assert!(parse(extra).is_err(), "accepted {why}: {extra}");
    }
    let many: Vec<String> = (0..17).map(|i| format!("\"{{Documents}}/s{i}\"")).collect();
    let err = parse(&format!("{ok}save_dirs = [{}]\n", many.join(", "))).unwrap_err();
    assert!(err.contains("more than"), "{err}");

    // The run's copy keeps every key.
    let m = parse(&format!(
        "{ok}directions = \"d.json\"\nsave_dirs = [\"{{Documents}}/My Games/G\"]\nsession_minutes = 5\n"
    ))
    .unwrap();
    let copy = m.to_toml().unwrap();
    assert_eq!(
        Mission::parse(copy.as_bytes(), &std::env::temp_dir()).unwrap(),
        m
    );
}

#[test]
fn the_template_shows_the_live_keys_with_guessed_save_folders() {
    let t = template(None, None, None, None);
    for key in [
        "# selftest",
        "# game_profile",
        "# launcher",
        "# directions",
        "save_dirs",
        "# session_minutes",
        "# ask_wait_seconds",
        "# boot_seconds",
        "{Documents}",
        "{SavedGames}",
        "Cyberpunk 2077",
        "Red Dead Redemption 2",
        "Guesses",
    ] {
        assert!(t.contains(key), "the template lacks {key}");
    }
    // Filled in, it still parses with consent never.
    let filled = template(Some("C:/Games/X/x.exe"), Some("D:/sh/x"), None, None);
    assert!(!Mission::parse(filled.as_bytes(), &base())
        .unwrap()
        .live
        .may_launch());
}
