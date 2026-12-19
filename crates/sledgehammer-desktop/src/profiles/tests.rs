use super::*;
use serde_json::json;

const SIMPLE: &str = r#"schema=1
id="studio"
name="Studio"
[[profiles]]
id="city-story"
title="City"
exe="City.exe"
"#;

fn write(root: &Path, src: &str) {
    fs::create_dir_all(root).unwrap();
    fs::write(root.join(MANIFEST), src).unwrap();
}

#[test]
fn strict_types_ids_names_and_pairs() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for invalid in [
        "custom", "CON", "aux", "lpt1", "com9", "Bad", "../slug", "a.b", "a/b", "-dash", "",
    ] {
        write(root, &SIMPLE.replace("city-story", invalid));
        assert!(load(root).is_err(), "{invalid}");
    }
    for invalid in [
        "../Game.exe",
        "launch.bat",
        "C:evil.exe",
        "con.exe",
        "NUL.txt.exe",
        "evil .exe:stream",
        "*.exe",
    ] {
        write(root, &SIMPLE.replace("City.exe", invalid));
        assert!(load(root).is_err(), "{invalid}");
    }
    for invalid in [
        r#"check="project-check-v1""#,
        r#"diagnostics="launch""#,
        r#"command="tool.exe""#,
        r#"exclude_exes=["city.EXE"]"#,
        r#"exclude_exes=["a.exe","A.exe"]"#,
        r#"directions="one.json""#,
        r#"steam_folder="../files""#,
        r#"required_checks=["build"]"#,
        r#"theme="other""#,
        r#"provisional="yes""#,
    ] {
        write(root, &format!("{SIMPLE}{invalid}"));
        assert!(load(root).is_err(), "{invalid}");
    }
    write(
        root,
        &format!("{SIMPLE}[[profiles]]\nid='city-story'\ntitle='Other'\nexe='Other.exe'"),
    );
    assert!(load(root).is_err());
    write(root, &"a".repeat(65537));
    assert!(load(root).is_err());
}

#[test]
fn catalog_keeps_external_untrusted_and_rejects_ambiguity() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("studio");
    let other = temp.path().join("renamed");
    write(&first, SIMPLE);
    write(&other, SIMPLE);
    assert!(!load(&first).unwrap()[0].installed);
    assert!(
        resolve(vec![(first.clone(), true)])[0]
            .as_ref()
            .unwrap()
            .installed
    );
    assert!(resolve(vec![(other.clone(), true)])[0].is_err());
    assert!(resolve(vec![(first.clone(), true), (other.clone(), false)])
        .iter()
        .all(Result::is_err));
    write(&other, &SIMPLE.replace("studio", "other"));
    assert!(resolve(vec![(first.clone(), true), (other.clone(), false)])
        .iter()
        .all(Result::is_err));
    write(
        &other,
        &SIMPLE
            .replace("studio", "other")
            .replace("city-story", "sandbox"),
    );
    let catalog = resolve(vec![(first, true), (other, false)]);
    assert_eq!(catalog.len(), 2);
    assert!(!catalog[1].as_ref().unwrap().installed);
}

#[test]
fn relative_files_and_licenses_are_bounded() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for name in [
        "LICENSE-MPL-2.0",
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "LICENSE",
        "NOTICE.txt",
    ] {
        fs::write(root.join(name), "sample").unwrap();
        write(root, &format!("licenses=['{name}']\n{SIMPLE}"));
        assert!(load(root).is_ok(), "{name}");
    }
    for name in [
        "../LICENSE",
        "./LICENSE",
        "C:/LICENSE",
        "unknown.exe",
        "missing.md",
        "a//LICENSE",
    ] {
        write(root, &format!("licenses=['{name}']\n{SIMPLE}"));
        assert!(load(root).is_err());
    }
    fs::write(root.join("LICENSE"), [0, 1, 2]).unwrap();
    write(root, &format!("licenses=['LICENSE']\n{SIMPLE}"));
    assert!(load(root).is_err());
}

#[test]
fn validates_pair_by_content_and_pins_exact_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut pack = json!({"schema":"sledgehammer.engine-pack/1","id":"fiction","version":1,"maintained_in":"other/repo",
        "recognise":[{"signal":"image_string","text":"Example","weight":1}],"min_recognition":1,"sources":[],"hashes":[],"recipes":[],"hazards":[],
        "titles":[{"id":"city","exe":"City.exe","role":"target","note":"Sample."}],"oracles":[]});
    let d = json!({"schema":"sledgehammer.run-directions/1","id":"campaign","version":1,"maintained_in":"other/repo",
        "game":{"pack":"fiction","title":"city","exe":"City.exe"},"mode":"Single player.","states":[{"id":"town","looks_like":"Town square."}],
        "start":"town","actions":[],"wishes":[{"id":"journal","note":"Identify the journal."}]});
    let src =
        format!("{SIMPLE}directions='d.json'\nengine_pack='p.json'\ncheck='project-check-v1'\n");
    write(root, &src);
    fs::write(root.join("d.json"), d.to_string()).unwrap();
    assert!(load(root).is_err());
    fs::write(root.join("p.json"), pack.to_string()).unwrap();
    let profile = load(root).unwrap().remove(0);
    assert_eq!(profile.game, "city");
    assert_eq!(profile.counts, (1, 1));
    assert!(profile.check && !profile.installed);
    fs::write(root.join("d.json"), format!("{d}\n")).unwrap();
    assert_ne!(profile.pins, load(root).unwrap()[0].pins);
    write(root, &format!("{src}required_checks=['status']"));
    assert!(load(root).is_err());
    write(root, &src.replace("City.exe", "Wrong.exe"));
    assert!(load(root).is_err());
    write(root, &src);
    pack["titles"][0]["exe"] = json!("");
    fs::write(root.join("p.json"), pack.to_string()).unwrap();
    assert!(load(root).is_err());
    write(
        root,
        &format!("{src}provisional=true\nrequired_checks=['sample_check']"),
    );
    assert!(load(root).unwrap()[0].provisional);
}

#[test]
fn only_exact_installed_checker_matches() {
    let source = Profile {
        slug: "campaign".into(),
        framework_id: "studio".into(),
        exe: "Game.exe".into(),
        check: true,
        pins: Some(["a".into(), "b".into()]),
        ..Default::default()
    };
    let mut registered = source.clone();
    assert!(!source.same_checker(&registered));
    registered.installed = true;
    assert!(source.same_checker(&registered));
    registered.pins = Some(["c".into(), "b".into()]);
    assert!(!source.same_checker(&registered));
    assert!(!source.installed);
}

#[test]
fn installed_catalog_never_returns_a_partial_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("NOTICE.txt"), "").unwrap();
    fs::write(dir.join("README.md"), "").unwrap();
    for i in 0..MAX_ROOTS {
        fs::create_dir(dir.join(format!("kit-{i}"))).unwrap();
    }
    assert_eq!(scan(dir).unwrap().len(), MAX_ROOTS);
    fs::create_dir(dir.join("extra")).unwrap();
    assert!(scan(dir).unwrap_err().contains("framework folders"));
    for i in 0..MAX_ENTRIES - MAX_ROOTS - 2 {
        fs::write(dir.join(format!("notice-{i}")), "").unwrap();
    }
    assert!(scan(dir).unwrap_err().contains("entries"));
}

#[test]
fn sync_section_is_strict_data_only_and_validates_paths_and_prefixes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    // Valid standard [profiles.sync] with default branch_prefix and optional requirements omitted.
    let minimal = format!(
        "{SIMPLE}\n[profiles.sync]\nprotocol=\"package-sync-v1\"\nlibrary=\"fablex.core\"\ntable_path=\"data/addrlib/fablex-ids.json\"\n"
    );
    write(root, &minimal);
    let loaded = load(root).unwrap();
    let sync = loaded[0].sync.as_ref().unwrap();
    assert_eq!(sync.protocol, "package-sync-v1");
    assert_eq!(sync.library, "fablex.core");
    assert_eq!(sync.table_path, "data/addrlib/fablex-ids.json");
    assert_eq!(sync.requirements, None);
    assert_eq!(sync.branch_prefix, "sledgehammer");

    // Valid [profiles.sync] with explicit requirements and custom nested branch_prefix.
    let full = format!(
        "{minimal}requirements=\"data/addrlib/requirements.json\"\nbranch_prefix=\"addrlib/sledgehammer\"\n"
    );
    write(root, &full);
    let loaded = load(root).unwrap();
    let sync = loaded[0].sync.as_ref().unwrap();
    assert_eq!(
        sync.requirements.as_deref(),
        Some("data/addrlib/requirements.json")
    );
    assert_eq!(sync.branch_prefix, "addrlib/sledgehammer");

    // Valid inline table form.
    let inline = format!(
        "{SIMPLE}sync={{ protocol=\"package-sync-v1\", library=\"mini.core\", table_path=\"ids.json\" }}\n"
    );
    write(root, &inline);
    assert_eq!(
        load(root).unwrap()[0].sync.as_ref().unwrap().library,
        "mini.core"
    );

    // Reject unknown keys (especially executable commands), invalid protocols, bad paths, and unsafe branch prefixes.
    for invalid in [
        format!("{SIMPLE}sync=\"cmd.exe\"\n"),
        format!("{minimal}command=\"powershell.exe\"\n"),
        minimal.replace("package-sync-v1", "shell-v1"),
        minimal.replace("fablex.core", "../evil"),
        minimal.replace("fablex.core", "-leading"),
        minimal.replace("fablex.core", "a..b"),
        minimal.replace("data/addrlib/fablex-ids.json", "../escape.json"),
        minimal.replace("data/addrlib/fablex-ids.json", "/abs/ids.json"),
        minimal.replace("data/addrlib/fablex-ids.json", "data/addrlib/ids.txt"),
        minimal.replace("data/addrlib/fablex-ids.json", "data/con.json"),
        format!("{minimal}requirements=\"../outside.json\"\n"),
        format!("{minimal}branch_prefix=\"main\"\n"),
        format!("{minimal}branch_prefix=\"master\"\n"),
        format!("{minimal}branch_prefix=\"HEAD\"\n"),
        format!("{minimal}branch_prefix=\"a..b\"\n"),
        format!("{minimal}branch_prefix=\"bad.lock\"\n"),
        format!("{minimal}branch_prefix=\"-dash\"\n"),
        format!("{minimal}branch_prefix=\"a/b/c/d/e\"\n"),
    ] {
        write(root, &invalid);
        assert!(load(root).is_err(), "expected error for:\n{invalid}");
    }
}

#[test]
fn autopilot_section_is_strict_and_keeps_the_sync_profile() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let sync = "[profiles.sync]\nprotocol=\"package-sync-v1\"\nlibrary=\"fablex.core\"\ntable_path=\"ids.json\"\n";
    let autopilot = "[profiles.autopilot]\nschema=\"sledgehammer.autopilot-policy/1\"\nmodel_may_approve=[\"breadth\",\"patch_carry\"]\ncontract_after_clean_runs=4\ncarry_on_patch=\"off\"\nflag_without_semantic_road=true\nmax_road_error_ppm=1_000\nbreadth_wrong_rate_ceiling=0.005\nconsent_ceiling=\"ask\"\n";
    for valid in [
        format!("{SIMPLE}{sync}{autopilot}"),
        format!("{SIMPLE}{autopilot}{sync}"),
        format!("{SIMPLE}autopilot={{ schema=\"sledgehammer.autopilot-policy/1\" }}\n{sync}"),
    ] {
        write(root, &valid);
        let loaded = load(root).unwrap();
        assert_eq!(
            loaded[0].sync.as_ref().unwrap().library,
            "fablex.core",
            "{valid}"
        );
    }
    let full = format!("{SIMPLE}{sync}{autopilot}");
    for invalid in [
        format!("{full}model_may_approve_all=true\n"),
        full.replace("schema=\"sledgehammer.autopilot-policy/1\"\n", ""),
        full.replace("\"off\"", "\"three_roads\""),
        full.replace("0.005", "1.5"),
        full.replace("0.005", "nan"),
        full.replace(
            "contract_after_clean_runs=4",
            "contract_after_clean_runs=-1",
        ),
        format!("{SIMPLE}autopilot=\"standing\"\n"),
    ] {
        write(root, &invalid);
        assert!(load(root).is_err(), "expected error for:\n{invalid}");
    }
}
