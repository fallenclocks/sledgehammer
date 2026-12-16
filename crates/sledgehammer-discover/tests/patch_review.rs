//! Synthetic patch drill. Only the independent test oracle knows the expected results.
use serde_json::{json, Value};
use sledgehammer_discover::{
    export::export_review,
    naming::file_sha256,
    patch,
    project::{index, IndexOptions, Project},
    regenerate, NewBuild, PatchOptions,
};
use sledgehammer_scan::{
    testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA},
    AnchorTable, PeImage, Rva, SigError, Signature,
};
use std::{fs, path::PathBuf};

const IDS: [&str; 3] = ["health.get", "health.set", "health.value"];
const GET: &str = "8B 41 ?? 89 02 C3";
const SET: &str = "89 D0 89 41 ?? C3";

fn image(build: &str) -> Vec<u8> {
    let mut text = Blob::code(section_rva(0), 256);
    let mut pdata = Blob::data(section_rva(1), 128);
    let unwind = pdata.put(32, &[1, 0, 0, 0]);
    let disp = if build == "C" { 0x28 } else { 0x20 };
    let get = [0x8b, 0x41, disp, 0x89, 0x02, 0xc3];
    let set = [0x89, 0xd0, 0x89, 0x41, disp, 0xc3];
    // Sorted unwind entries. B deliberately recycles A's setter for the getter.
    let slots = if build == "A" {
        [(0, get), (64, set)]
    } else {
        [(64, get), (128, set)]
    };
    for (i, (at, body)) in slots.into_iter().enumerate() {
        let start = text.put(at, &body);
        pdata.put_u32(i * 12, start);
        pdata.put_u32(i * 12 + 4, start + body.len() as u32);
        pdata.put_u32(i * 12 + 8, unwind);
    }
    PeBuilder::new()
        .data_directory(3, pdata.rva, 24)
        .section(".text", SCN_CODE, text.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .build_file()
}

fn full_history(steam: Option<u64>) {
    let [a, b, c] = ["A", "B", "C"].map(image);
    let build = |bytes: &[u8]| NewBuild {
        exe_sha256: file_sha256(bytes),
        exe_version: String::new(),
        steam_build_id: steam,
    };
    let (sha_a, sha_b, sha_c) = (file_sha256(&a), file_sha256(&b), file_sha256(&c));
    assert!(sha_a > sha_b);
    let anchors = serde_json::from_value(json!({
        "health.get":{"kind":"function","signatures":[{"kind":"pattern","pattern":GET}]},
        "health.set":{"kind":"function","signatures":[{"kind":"pattern","pattern":SET}]},
        "health.value":{"kind":"field_offset","signatures":[
            {"kind":"field_disp","pattern":GET,"disp_at":2,"size":1}]}
    }))
    .unwrap();
    let mut table = AnchorTable {
        anchors,
        ..Default::default()
    };
    for bytes in [&a, &b] {
        let pe = PeImage::from_file_bytes(bytes).unwrap();
        table = regenerate(&table, &build(bytes), &pe).unwrap().0;
    }
    let new = PeImage::from_file_bytes(&c).unwrap();
    let compare = |prior: Option<&[u8]>| {
        let old = prior.map(|bytes| PeImage::from_file_bytes(bytes).unwrap());
        patch(
            &table,
            &build(&c),
            &new,
            old.as_ref(),
            &PatchOptions::default(),
        )
    };
    let (updated, report) = compare(Some(&b)).unwrap();
    assert_eq!(report.baseline.unwrap().exe_sha256, sha_b);
    assert_eq!(report.new_build.exe_sha256, sha_c);
    assert_eq!(updated.builds.len(), 3);
    for (sha, entry) in &table.builds {
        assert_eq!(&updated.builds[sha], entry);
    }
    assert_eq!(report.needs_attention, 0);
    assert_eq!(report.ids.len(), 3);
    for (id, old, new) in [(IDS[0], 4160, 4160), (IDS[1], 4224, 4224), (IDS[2], 32, 40)] {
        let entry = report.ids.iter().find(|e| e.id == id).unwrap();
        assert_eq!(
            (entry.old_rva, entry.new_rva),
            (Some(Rva(old)), Some(Rva(new)))
        );
    }
    let mut unknown = b.clone();
    unknown.push(0);
    assert!(compare(Some(&unknown)).is_err());
    assert!(compare(Some(&c)).is_err());
    assert!(compare(None).unwrap_err().contains("ambiguous"));
    assert!(regenerate(&table, &build(&c), &new).is_err());
}

#[test]
fn previous_exe_selects_b_without_steam_ids() {
    full_history(None);
}

#[test]
fn previous_exe_selects_b_with_tied_steam_ids() {
    full_history(Some(100));
}

fn contract(write: bool) -> Value {
    let mut c = json!({
        "receiver":{"instance":"Health"}, "parameters":["ptr","ptr"],
        "return_transport":{"output":{"index":1,"value":"f32"}},
        "lifetime":"call", "thread":"main", "phase":"update",
        "error_path":"infallible", "state_effect":"read_only"
    });
    if write {
        c["parameters"] = json!(["ptr", "u32"]);
        c["return_transport"] = json!({"direct":"void"});
        c["state_effect"] = json!("write");
    }
    c
}

fn review(selection: &Value) -> Value {
    let decisions: Vec<_> = IDS
        .iter()
        .enumerate()
        .filter(|(_, id)| {
            selection["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["id"] == **id)
        })
        .map(|(i, id)| {
            json!({
                "id":id, "reviewer":"lab", "decision":"approve", "contract_revision":1,
                "basis":"independent_fixture", "rationale":"checked against wrapper declarations",
                "alternatives":"distinguish receiver stores from output stores",
                "reviewed":(i < 2).then(||contract(i == 1))
            })
        })
        .collect();
    json!({"schema":1,"selection_sha256":file_sha256(selection.to_string().as_bytes()),"decisions":decisions})
}

#[test]
fn address_reuse_and_field_movement_require_fresh_evidence() {
    let save = std::env::var_os("SLEDGEHAMMER_PATCH_FIXTURES").map(PathBuf::from);
    if let Some(root) = &save {
        assert!(root.is_absolute());
        fs::create_dir(root).unwrap();
    }
    let base = section_rva(0);
    let mut previous: Vec<Value> = vec![];
    let releases = tempfile::tempdir().unwrap();
    let mut attempted = 0;
    let mut located = 0;
    let mut correct = 0;
    let mut wrong = 0;
    let mut blocked = 0;
    for (name, truth, changes) in [
        ("A", [base, base + 64, 32], ["added"; 3]),
        (
            "B",
            [base + 64, base + 128, 32],
            ["moved", "moved", "same_location"],
        ),
        (
            "C",
            [base + 64, base + 128, 40],
            ["same_location", "same_location", "moved"],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("install");
        let fixture = save.as_ref().map(|root| root.join(name));
        if let Some(path) = &fixture {
            fs::create_dir(path).unwrap();
        }
        let out = fixture.as_deref().unwrap_or(dir.path()).join("project");
        fs::create_dir(&install).unwrap();
        let exe = image(name);
        fs::write(install.join("sample.exe"), &exe).unwrap();
        let sha = file_sha256(&exe);
        let pe = PeImage::from_file_bytes(&exe).unwrap();
        let locate = |s: &Value| {
            serde_json::from_value::<Signature>(s.clone())
                .unwrap()
                .resolve(&pe)
                .unwrap()
                .0
        };
        let patterns = [GET, SET].map(|p| json!({"kind":"pattern","pattern":p}));
        let fields = [(GET, 2), (SET, 4)]
            .map(|(p, d)| json!({"kind":"field_disp","pattern":p,"disp_at":d,"size":1}));
        let sites = patterns.each_ref().map(locate);
        let offset = locate(&fields[0]);
        assert_eq!(offset, locate(&fields[1]));
        let field = format!("Health+0x{offset:X}:u32");
        let subjects = sites.map(|rva| format!("{sha}+0x{rva:X}"));
        let records = [0, 1].map(|i| {
            json!({
                "id":IDS[i], "source":"access", "predicate":(["reads","writes"][i]),
                "subject":subjects[i],"object":field,"scope":sha
            })
        });
        let facts_path = dir.path().join("facts.json");
        fs::write(
            &facts_path,
            json!({
                "schema":"sledgehammer.observations/1","fixture":false,"build":sha,
                "sources":[{"id":"access","kind":"access","locator":"sample.exe","sha256":sha,
                "reader":"fixture","version":"1","domain":"lab"}],"records":records
            })
            .to_string(),
        )
        .unwrap();
        index(
            &install,
            &out,
            &IndexOptions {
                observations: Some(facts_path),
                ..IndexOptions::default()
            },
        )
        .unwrap();
        let project = Project::open(&out).unwrap();
        let facts = project.observations(&out).unwrap();
        let function = |i: usize| {
            let record = facts
                .records()
                .iter()
                .find(|r| r.subject == subjects[i] && r.object == field)
                .unwrap();
            json!({
                "id":IDS[i],"kind":"function","expected":sites[i],"signatures":[patterns[i]],
                "proposed":contract(i==1),
                "proposal":{"subject":subjects[i],"status":"inferred_role",
                    "label":(["ReadHealth","WriteHealth"][i]),"support":[record.id],
                    "fields":[field],"signature":(["fn(ptr, ptr)","fn(ptr, u32)"][i])}
            })
        };
        let selection = json!({
            "schema":1,"build":sha,"revision":project.revision,"previous":previous,
            "entries":[function(0),function(1),{
                "id":IDS[2],"kind":"field_offset","expected":offset,"owner":"Health",
                "scalar":"u32","signatures":fields
            }]
        });
        let run = |s: &Value| {
            export_review(
                &out,
                &exe,
                s.to_string().as_bytes(),
                review(s).to_string().as_bytes(),
                None,
            )
            .unwrap()
        };
        let bundle = run(&selection);
        assert_eq!(bundle["rejected"], json!([]), "{name}: {bundle}");
        assert_eq!(bundle["attempted"], 3);
        assert!(bundle["approved"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d.get("reopens_parent_sha256").is_none()));
        package_drill(
            releases.path(),
            name,
            &out,
            &install.join("sample.exe"),
            &selection,
            truth,
        );
        if name == "C" {
            restore_same_build(
                releases.path(),
                save.as_deref(),
                &out,
                &install.join("sample.exe"),
                truth[1],
            );
        }
        attempted += 3;
        located += 3;
        for (i, id) in IDS.iter().enumerate() {
            let candidate = bundle["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == *id)
                .unwrap();
            assert_eq!(bundle["diff"][*id], changes[i]);
            if candidate["expected"] == truth[i] {
                correct += 1;
            } else {
                wrong += 1;
            }
        }
        if let Some(root) = &save {
            let path = root.join(name);
            fs::write(
                path.join("truth.json"),
                json!({"health.get":truth[0],"health.set":truth[1],"health.value":truth[2]})
                    .to_string(),
            )
            .unwrap();
            let n = match name {
                "A" => 1,
                "B" => 2,
                _ => 3,
            };
            fs::copy(
                releases.path().join(format!("{n}.json")),
                path.join("db.json"),
            )
            .unwrap();
            fs::copy(releases.path().join("valid-plan"), path.join("plan.json")).unwrap();
            fs::create_dir(path.join("package")).unwrap();
            for file in ["manifest.json", "table.shrt"] {
                fs::copy(
                    releases.path().join(n.to_string()).join(file),
                    path.join("package").join(file),
                )
                .unwrap();
            }
            fs::write(path.join("sample.exe"), &exe).unwrap();
            for (file, doc) in [
                ("selection", &selection),
                ("review", &review(&selection)),
                ("bundle", &bundle),
            ] {
                fs::write(path.join(format!("{file}.json")), doc.to_string()).unwrap();
            }
        }
        // Submit each negative alone, renewing its digest and review. Count
        // unique locator hits separately from rejected contracts and stale sites.
        let mut reject = |entry: Value, failure: Option<&str>| {
            let mut s = selection.clone();
            s["entries"] = json!([entry]);
            let result = run(&s);
            assert_eq!(result["attempted"], 1);
            assert_eq!(result["rejected"].as_array().unwrap().len(), 1, "{result}");
            assert_eq!(result["rejected"][0]["id"], entry["id"]);
            assert_eq!(result["candidates"], json!([]));
            attempted += 1;
            let signatures: Vec<Signature> =
                serde_json::from_value(entry["signatures"].clone()).unwrap();
            let sites = signatures
                .iter()
                .map(|sig| sig.resolve(&pe))
                .collect::<Result<Vec<_>, _>>();
            match (sites, failure) {
                (Ok(hits), None) => {
                    assert!(!hits.is_empty() && hits.iter().all(|r| *r == hits[0]));
                    located += 1;
                    blocked += 1;
                }
                (Err(SigError::NotFound { .. }), Some("not found")) => {}
                (Err(SigError::Ambiguous { rvas, .. }), Some("ambiguous")) => {
                    assert_eq!(rvas, truth[..2]);
                }
                other => panic!("unexpected locator result: {other:?}"),
            }
            if let Some(reason) = failure {
                assert!(
                    result["rejected"][0]["reason"]
                        .as_str()
                        .unwrap()
                        .contains(reason),
                    "{result}"
                );
            }
        };
        let mut bad = function(0);
        bad["proposed"]["receiver"]["instance"] = json!("Inventory");
        reject(bad, None);
        if name != "A" {
            let i = if name == "B" { 1 } else { 2 };
            let mut stale = selection["entries"][i].clone();
            stale["expected"] = previous[i]["expected"].clone();
            reject(stale, None);
        }
        if name == "B" {
            // A's setter address now has a valid unique locator and fresh
            // read evidence. It still cannot satisfy the setter's write role.
            let mut reused = function(1);
            let getter = function(0);
            for key in ["expected", "signatures", "proposal"] {
                reused[key] = getter[key].clone();
            }
            reused["proposal"]["label"] = json!("WriteHealth");
            reused["proposal"]["signature"] = json!("fn(ptr, u32)");
            reject(reused, None);
        }
        if name == "C" {
            let mut abi = function(0);
            abi["proposed"]["return_transport"] = json!({"direct":"f32"});
            abi["proposal"]["signature"] = json!("fn(ptr, ptr) -> f32");
            reject(abi, None);
            // Both wrappers share a return and padding, so a weakened
            // locator splits into two plausible starts. The old exact
            // displacement, in contrast, no longer occurs anywhere.
            for (pattern, reason) in [
                ("?? ?? ?? ?? ?? C3 CC CC CC CC", "ambiguous"),
                ("8B 41 20 89 02 C3", "not found"),
            ] {
                let mut changed = function(0);
                changed["signatures"][0]["pattern"] = json!(pattern);
                reject(changed, Some(reason));
            }
        }
        previous = selection["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                json!({
                    "id":e["id"],"kind":e["kind"],"expected":e["expected"],"contract_revision":1
                })
            })
            .collect::<Vec<Value>>();
    }
    let unresolved = attempted - correct - wrong - blocked;
    eprintln!("attempted={attempted} located={located} correct={correct} wrong={wrong} unresolved={unresolved} blocked={blocked}");
    assert_eq!(
        (attempted, located, correct, wrong, unresolved, blocked),
        (18, 16, 9, 0, 2, 7)
    );
}
fn package_drill(
    root: &std::path::Path,
    name: &str,
    project: &std::path::Path,
    exe_path: &std::path::Path,
    selection: &Value,
    truth: [u32; 3],
) {
    use sledgehammer_discover::{
        address_db::{build_address_db, AddressDb},
        match_builds::migrate_address_db,
        package::run,
    };
    use sledgehammer_scan::package::{Package, Requirements};
    let exe = fs::read(exe_path).unwrap();
    let image = PeImage::from_file_bytes(&exe).unwrap();
    let build = file_sha256(&exe);
    let release = match name {
        "A" => 1,
        "B" => 2,
        _ => 3,
    };
    let parent = root.join((release - 1).to_string());
    let parent_db = root.join(format!("{}.json", release - 1));
    let fresh = build_address_db(&image, &build).unwrap();
    let db = if release == 1 {
        fresh.clone()
    } else {
        let old: AddressDb = serde_json::from_slice(&fs::read(&parent_db).unwrap()).unwrap();
        migrate_address_db(&old, &image, &build).unwrap().0
    };
    let db_path = root.join(format!("{release}.json"));
    let raw = serde_json::to_vec(&db).unwrap();
    fs::write(&db_path, &raw).unwrap();
    let mut symbols = vec![];
    for i in 0..2 {
        let row = db
            .functions
            .iter()
            .find(|r| r.rva == truth[i] && !r.quarantined)
            .unwrap();
        let held = i == 1 && release == 3;
        let replaces = if release > 1 && !held {
            let prior: Value =
                serde_json::from_slice(&fs::read(parent.join("manifest.json")).unwrap()).unwrap();
            let old = prior["symbols"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["key"] == IDS[i])
                .unwrap();
            db.functions
                .iter()
                .find(|r| {
                    r.quarantined
                        && old["record_sha256"]
                            == file_sha256(
                                json!(["demo.health", "function", r.id])
                                    .to_string()
                                    .as_bytes(),
                            )
                })
                .map(|r| r.id)
        } else {
            None
        };
        symbols.push(json!({"key":IDS[i],"id":90+i,"kind":"function","domain":"health","contract_revision":1,"status":if held{"held"}else{"available"},"record":(!held).then_some(row.id),"replaces_record":replaces}));
    }
    symbols.push(json!({"key":IDS[2],"id":75,"kind":"field_offset","domain":"stats","contract_revision":1,"status":"available","owner":"Health","width":4}));
    if release > 1 {
        symbols.push(json!({"key":"alpha.pending","id":4,"kind":"data","domain":"other","contract_revision":1,"status":"retired"}))
    }
    let selection_path = root.join("selection");
    let review_path = root.join("review");
    let plan_path = root.join("plan");
    fs::write(&selection_path, selection.to_string()).unwrap();
    let review = review(selection).to_string();
    fs::write(&review_path, &review).unwrap();
    let mut plan = json!({"schema":1,"library":"demo.health","release":release,"parent_sha256":(release>1).then(||file_sha256(&fs::read(parent.join("manifest.json")).unwrap())),"database_sha256":file_sha256(&raw),"review_sha256":file_sha256(review.as_bytes()),"symbols":symbols});
    let invoke = |p: &Value, dir: &std::path::Path, prior_exe: Option<&std::path::Path>| {
        fs::write(&plan_path, p.to_string()).unwrap();
        let mut pairs = vec![
            ("--exe", exe_path),
            ("--db", &db_path),
            ("--selection", &selection_path),
            ("--review", &review_path),
            ("--project", project),
            ("--plan", &plan_path),
            ("--out", dir),
        ];
        if release > 1 {
            pairs.extend([
                ("--parent", parent.as_path()),
                ("--parent-db", parent_db.as_path()),
            ])
        }
        if let Some(path) = prior_exe {
            pairs.push(("--parent-exe", path))
        }
        let args: Vec<_> = pairs
            .into_iter()
            .flat_map(|(k, v)| [k.to_owned(), v.display().to_string()])
            .collect();
        run("compile-package", &args)
    };
    let compile = |p: &Value, dir: &std::path::Path| invoke(p, dir, None);
    let dir = root.join(release.to_string());
    compile(&plan, &dir).unwrap_or_else(|e| panic!("{name}: {e} {plan}"));
    fs::write(root.join("valid-plan"), plan.to_string()).unwrap();
    let repeat = root.join(format!("{release}-repeat"));
    plan["symbols"].as_array_mut().unwrap().reverse();
    compile(&plan, &repeat).unwrap();
    let manifest = fs::read(dir.join("manifest.json")).unwrap();
    let table = fs::read(dir.join("table.shrt")).unwrap();
    assert_eq!(manifest, fs::read(repeat.join("manifest.json")).unwrap());
    assert_eq!(table, fs::read(repeat.join("table.shrt")).unwrap());
    assert!(!String::from_utf8_lossy(&manifest).contains("wrapper declarations"));
    if release == 1 {
        review_set_drill(root, project, exe_path, selection, &plan, &dir);
    }
    let pkg = Package::open(&manifest, &table, "demo.health", &build).unwrap();
    assert!(Package::open(&manifest, &table, "other", &build).is_err());
    assert!(Package::open(&manifest, &table, "demo.health", &"0".repeat(64)).is_err());
    assert!(Package::open(&manifest, &table[1..], "demo.health", &build).is_err());
    let client = json!({"library":"demo.health","features":[
    {"name":"read","dependencies":[{"key":"health.get","kind":"function","domain":"health","contract_revision":1},{"id":90,"kind":"function","domain":"health","contract_revision":1},{"id":1,"kind":"data","domain":"other","contract_revision":1,"optional":true}]},
    {"name":"write","dependencies":[{"id":91,"kind":"function","domain":"health","contract_revision":1}]},
    {"name":"stats","dependencies":[{"id":75,"kind":"field_offset","domain":"stats","contract_revision":1}]}
    ]});
    let client_path = root.join("client.json");
    fs::write(&client_path, client.to_string()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .arg("check-package")
        .arg("--package")
        .arg(&dir)
        .arg("--exe")
        .arg(exe_path)
        .arg("--requirements")
        .arg(&client_path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(if release == 3 { 2 } else { 0 }),
        "{output:?}"
    );
    let compare_pair = |current: &std::path::Path, prior: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .arg("check-package")
            .arg("--package")
            .arg(current)
            .arg("--exe")
            .arg(exe_path)
            .arg("--requirements")
            .arg(&client_path)
            .arg("--compare-parent")
            .arg(prior)
            .output()
            .unwrap()
    };
    let compare = |prior: &std::path::Path| compare_pair(&dir, prior);
    let wrong = compare(&dir);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(wrong.stdout.is_empty());
    if release > 1 {
        let comparison = compare(&parent);
        assert_eq!(
            comparison.status.code(),
            output.status.code(),
            "{comparison:?}"
        );
        let data: Value = serde_json::from_slice(&comparison.stdout).unwrap();
        let impact = &data["impact"];
        assert_eq!(impact["schema"], "sledgehammer.package-impact/1");
        assert_eq!(impact["build"], build);
        assert_eq!(impact["parent_sha256"], plan["parent_sha256"]);
        assert_eq!(
            impact["totals"],
            json!({"required":4,"available":if release==2{4}else{3},"optional":1,"optional_available":0,"held":if release==3{1}else{0},"missing":1,"unscored":5})
        );
        let rows = impact["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0]["id"], "90");
        assert_eq!(rows[1]["key"], "health.get");
        assert_eq!(rows[2]["reason"], "missing");
        assert_eq!(rows[2]["enabled"], true);
        assert_eq!(rows[0]["address_reused"], release == 2);
        assert_eq!(rows[4]["address_reused"], false);
        assert_eq!(
            rows[4]["change"],
            if release == 3 { "moved" } else { "unchanged" }
        );
        assert_eq!(
            rows[3]["change"],
            if release == 3 { "held" } else { "moved" }
        );
        assert_eq!(rows[3]["enabled"], release == 2);
        assert_eq!(rows[3]["prior"]["status"], "available");
        assert!(rows.iter().all(|r| r.get("location").is_none()));
        // Rows carry contract commitments; this client pins none.
        let get = pkg
            .manifest()
            .symbols
            .iter()
            .find(|s| s.key == "health.get")
            .unwrap();
        assert!(get.contract_sha256.is_some());
        assert!(rows
            .iter()
            .all(|r| r["expected"]["contract_sha256"].is_null()));
        assert_eq!(
            rows[1]["current"]["contract_sha256"],
            json!(get.contract_sha256)
        );
        let broken = root.join(format!("{release}-broken"));
        fs::create_dir(&broken).unwrap();
        fs::copy(parent.join("manifest.json"), broken.join("manifest.json")).unwrap();
        fs::write(broken.join("table.shrt"), &table).unwrap();
        let invalid = compare(&broken);
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
    }
    if release == 3 {
        let variant = root.join("variant");
        fs::create_dir(&variant).unwrap();
        fs::write(variant.join("table.shrt"), &table).unwrap();
        let original: Value = serde_json::from_slice(&manifest).unwrap();
        let check = |doc: &Value| {
            fs::write(variant.join("manifest.json"), doc.to_string()).unwrap();
            let result = compare_pair(&variant, &parent);
            assert_eq!(result.status.code(), Some(1), "{result:?}");
            assert!(result.stdout.is_empty());
        };
        // The table remains well-formed. Only the link to the previous release breaks.
        for (id, field, value) in [
            (4, "status", json!("held")),
            (75, "owner", json!("Other")),
            (75, "width", json!(8)),
            (90, "contract_sha256", json!("0".repeat(64))),
            (91, "contract_revision", json!(2)),
            (91, "record_sha256", json!("0".repeat(64))),
            (91, "id", json!(92)),
        ] {
            let mut revised = original.clone();
            let row = revised["symbols"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|s| s["id"] == id)
                .unwrap();
            row[field] = value;
            let bytes = revised.to_string();
            assert!(Package::open(bytes.as_bytes(), &table, "demo.health", &build).is_ok());
            check(&revised);
        }
        let mut unordered = original.clone();
        unordered["symbols"].as_array_mut().unwrap().swap(0, 1);
        check(&unordered);
        let mut omitted = original.clone();
        omitted["symbols"].as_array_mut().unwrap().remove(0);
        check(&omitted);
        // Even a matching digest must not admit a parent from another library.
        let mut other: Value =
            serde_json::from_slice(&fs::read(parent.join("manifest.json")).unwrap()).unwrap();
        other["library"] = json!("another.library");
        let other_dir = root.join("foreign-parent");
        fs::create_dir(&other_dir).unwrap();
        fs::write(other_dir.join("manifest.json"), other.to_string()).unwrap();
        fs::copy(parent.join("table.shrt"), other_dir.join("table.shrt")).unwrap();
        let mut repinned = original;
        repinned["parent_sha256"] = json!(file_sha256(other.to_string().as_bytes()));
        fs::write(variant.join("manifest.json"), repinned.to_string()).unwrap();
        let result = compare_pair(&variant, &other_dir);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    }
    let req: Requirements = serde_json::from_value(client).unwrap();
    let report = pkg.check(&req).unwrap();
    let mut unsigned: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(unsigned["trust"]["mode"], "unsigned");
    unsigned.as_object_mut().unwrap().remove("trust");
    assert_eq!(unsigned, json!(report));
    pilot_drill(
        &dir,
        exe_path,
        &client_path,
        (release > 1).then_some(parent.as_path()),
        release,
    );
    signed_drill(&dir, exe_path, &client_path, &manifest, &table, release);
    assert_eq!(report.compatible, release != 3);
    assert!(report.features[0].enabled && report.features[2].enabled);
    for d in &req.features[0].dependencies[..2] {
        assert_eq!(pkg.lookup(&req.library, d), Ok(truth[0]));
        assert!(pkg.lookup("foreign", d).is_err())
    }
    assert_eq!(
        pkg.lookup(&req.library, &req.features[2].dependencies[0]),
        Ok(truth[2])
    );
    assert_eq!(
        pkg.lookup(&req.library, &req.features[1].dependencies[0]),
        if release == 3 {
            Err("held")
        } else {
            Ok(truth[1])
        }
    );
    let bad = root.join("bad");
    for (field, value) in [
        ("domain", json!("other.domain")),
        ("status", json!("held")),
        ("id", json!(0)),
        ("contract_sha256", Value::Null),
    ] {
        let mut changed: Value = serde_json::from_slice(&manifest).unwrap();
        let symbol = changed["symbols"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["id"] == 90)
            .unwrap();
        symbol[field] = value;
        assert!(Package::open(
            changed.to_string().as_bytes(),
            &table,
            "demo.health",
            &build
        )
        .is_err());
    }
    if release == 3 {
        let mut extraneous: Value = serde_json::from_str(&review).unwrap();
        extraneous["decisions"][1]["reopens_parent_sha256"] = plan["parent_sha256"].clone();
        let mut pinned = plan.clone();
        pinned["review_sha256"] = json!(file_sha256(extraneous.to_string().as_bytes()));
        fs::write(&review_path, extraneous.to_string()).unwrap();
        assert!(compile(&pinned, &bad)
            .unwrap_err()
            .contains("reopens_parent_sha256"));
        assert!(!bad.exists());
        fs::write(&review_path, &review).unwrap();
    }
    let mut stale = plan.clone();
    stale["review_sha256"] = json!("0".repeat(64));
    assert!(compile(&stale, &bad).is_err());
    let mut incompatible = plan.clone();
    let get = incompatible["symbols"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["id"] == 90)
        .unwrap();
    get["contract_revision"] = json!(2);
    assert!(compile(&incompatible, &bad).is_err());
    if release == 3 {
        let mut resurrect = plan.clone();
        resurrect["symbols"][0]["status"] = json!("held");
        assert!(compile(&resurrect, &bad).is_err());
        let mut missing = plan.clone();
        missing["symbols"].as_array_mut().unwrap().remove(0);
        assert!(compile(&missing, &bad).is_err());
        let mut unreviewed = plan.clone();
        let get = unreviewed["symbols"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["id"] == 90)
            .unwrap();
        get["replaces_record"] = Value::Null;
        assert!(compile(&unreviewed, &bad).is_err());
    }
    let mut duplicate = plan.clone();
    duplicate["symbols"][0]["id"] = json!(90);
    assert!(compile(&duplicate, &bad).is_err());
    if release > 1 {
        assert!(invoke(&plan, &bad, Some(exe_path))
            .unwrap_err()
            .contains("parent executable digest mismatch"));
        let mut foreign = plan.clone();
        let raw = serde_json::to_vec(&fresh).unwrap();
        foreign["database_sha256"] = json!(file_sha256(&raw));
        fs::write(&db_path, raw).unwrap();
        assert!(compile(&foreign, &bad).is_err());
        fs::write(&db_path, serde_json::to_vec(&db).unwrap()).unwrap();
    }
}

fn signed_drill(
    dir: &std::path::Path,
    exe: &std::path::Path,
    requirements: &std::path::Path,
    manifest: &[u8],
    table: &[u8],
    release: u32,
) {
    use ed25519_dalek::{Signer, SigningKey};
    use sledgehammer_scan::package::{Package, PublisherPolicy};
    let ephemeral = || {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        SigningKey::from_bytes(&seed)
    };
    let key = ephemeral();
    let public = key.verifying_key().to_bytes();
    let hex = public
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let signature = key.sign(manifest).to_bytes();
    let path = dir.with_extension("sig");
    fs::write(&path, signature).unwrap();
    let meta: Value = serde_json::from_slice(manifest).unwrap();
    let build = meta["build"].as_str().unwrap();
    let parent = meta["parent_sha256"].as_str();
    let policy = PublisherPolicy {
        public_key: public,
        minimum_release: Some(release),
        expected_parent: parent,
    };
    let open = |m: &[u8], t: &[u8], lib: &str, b: &str, p: &PublisherPolicy| {
        Package::open_verified(m, t, lib, b, p, &signature)
    };
    assert!(open(manifest, table, "demo.health", build, &policy).is_ok());
    assert!(open(manifest, table, "foreign", build, &policy).is_err());
    assert!(open(manifest, table, "demo.health", &"0".repeat(64), &policy).is_err());
    assert!(open(manifest, &table[1..], "demo.health", build, &policy).is_err());
    let mut altered = manifest.to_vec();
    altered.push(b' ');
    assert!(open(&altered, table, "demo.health", build, &policy).is_err());
    let other = ephemeral();
    assert!(open(
        manifest,
        table,
        "demo.health",
        build,
        &PublisherPolicy {
            public_key: other.verifying_key().to_bytes(),
            ..policy
        }
    )
    .is_err());
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .arg("check-package")
            .arg("--package")
            .arg(dir)
            .arg("--exe")
            .arg(exe)
            .arg("--requirements")
            .arg(requirements)
            .args(args)
            .output()
            .unwrap()
    };
    let sig = path.to_str().unwrap();
    let mut good = vec![
        "--publisher-key",
        &hex,
        "--signature",
        sig,
        "--minimum-release",
        "1",
    ];
    if let Some(p) = parent {
        good.extend(["--expected-parent", p]);
    }
    let output = run(&good);
    assert_eq!(
        output.status.code(),
        Some(if release == 3 { 2 } else { 0 }),
        "{output:?}"
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["trust"]["mode"], "verified");
    assert_eq!(
        report["trust"]["publisher_key_sha256"],
        file_sha256(&public)
    );
    assert_eq!(report["trust"]["manifest_sha256"], file_sha256(manifest));
    let answer_path = requirements.with_extension("answers");
    let mut score = good.clone();
    score.extend(["--pilot-score", answer_path.to_str().unwrap()]);
    let verified = run(&score);
    assert_eq!(verified.status.code(), output.status.code());
    let summary: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(summary["trust_mode"], "verified");
    assert!(summary.get("trust").is_none());
    for bad in [
        vec!["--signature", sig],
        vec!["--publisher-key", &hex],
        vec!["--minimum-release", "1"],
        vec![
            "--publisher-key",
            &hex,
            "--signature",
            sig,
            "--minimum-release",
            "4",
        ],
        vec![
            "--publisher-key",
            &hex,
            "--signature",
            sig,
            "--expected-parent",
            &hex,
        ],
    ] {
        assert_eq!(run(&bad).status.code(), Some(1));
    }
    let mut corrupt = signature;
    corrupt[0] ^= 1;
    fs::write(&path, corrupt).unwrap();
    assert_eq!(run(&good).status.code(), Some(1));
}

fn review_set_drill(
    root: &std::path::Path,
    project: &std::path::Path,
    exe: &std::path::Path,
    selection: &Value,
    plan: &Value,
    single: &std::path::Path,
) {
    use sledgehammer_discover::package::run;
    let write = |name: &str, input: &Value, mut decisions: Value| {
        let selection = format!("{name}-selection.json");
        let review = format!("{name}-review.json");
        let hash = file_sha256(input.to_string().as_bytes());
        decisions["selection_sha256"] = json!(hash);
        fs::write(root.join(&selection), input.to_string()).unwrap();
        fs::write(root.join(&review), decisions.to_string()).unwrap();
        json!({"selection":selection,"review":review,"selection_sha256":hash,"review_sha256":file_sha256(decisions.to_string().as_bytes())})
    };
    let compile = |batches: Value, target: &str, mut p: Value, extra: &[&str]| {
        let index = json!({"schema":"sledgehammer.review-set/1","batches":batches}).to_string();
        p["review_sha256"] = json!(file_sha256(index.as_bytes()));
        fs::write(root.join("index.json"), index).unwrap();
        fs::write(root.join("set-plan.json"), p.to_string()).unwrap();
        let mut args: Vec<_> = [
            ("--project", project.to_owned()),
            ("--exe", exe.to_owned()),
            ("--db", root.join("1.json")),
            ("--plan", root.join("set-plan.json")),
            ("--review-set", root.join("index.json")),
            ("--out", root.join(target)),
        ]
        .into_iter()
        .flat_map(|(k, p)| [k.to_owned(), p.display().to_string()])
        .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        run("compile-package", &args)
    };
    let mut first = selection.clone();
    first["entries"] = json!([selection["entries"][0], selection["entries"][1]]);
    let mut last = selection.clone();
    last["entries"] = json!([selection["entries"][2]]);
    let a = write("functions", &first, review(&first));
    let b = write("field", &last, review(&last));
    for (name, batches) in [("split", json!([a, b])), ("reverse", json!([b, a]))] {
        compile(batches, name, plan.clone(), &[]).unwrap();
        for file in ["manifest.json", "table.shrt"] {
            assert_eq!(
                fs::read(single.join(file)).unwrap(),
                fs::read(root.join(name).join(file)).unwrap()
            );
        }
    }
    let reject = |batches: Value| compile(batches, "invalid-set", plan.clone(), &[]).unwrap_err();
    assert!(compile(
        json!([a, b]),
        "invalid-set",
        plan.clone(),
        &["--review", "x"]
    )
    .is_err());
    let mut extra = review(&last);
    extra["decisions"][0]["reopens_parent_sha256"] = json!("0".repeat(64));
    assert!(
        reject(json!([a, write("unexpected-ack", &last, extra)])).contains("reopens_parent_sha256")
    );
    assert!(!root.join("invalid-set").exists());
    let mut bad = b.clone();
    bad["selection"] = json!("../field-selection.json");
    assert!(reject(json!([a, bad])).contains("adjacent"));
    bad = b.clone();
    bad["review_sha256"] = json!("0".repeat(64));
    assert!(reject(json!([a, bad])).contains("digest"));
    let mut stale = last.clone();
    stale["revision"] = json!("stale");
    reject(json!([a, write("stale", &stale, review(&stale))]));
    let mut omitted = review(&last);
    omitted["decisions"] = json!([]);
    assert!(reject(json!([a, write("partial", &last, omitted)])).contains("incomplete"));
    let mut withheld = review(&last);
    withheld["decisions"][0]["decision"] = json!("reject");
    assert!(reject(json!([b, write("duplicate", &last, withheld)])).contains("duplicate ID"));
    let mut old = first.clone();
    old["previous"] =
        json!([{"id":"health.value","kind":"field_offset","expected":32,"contract_revision":1}]);
    let mut mismatch = last.clone();
    mismatch["previous"] = old["previous"].clone();
    mismatch["previous"][0]["expected"] = json!(40);
    assert!(reject(json!([
        write("old", &old, review(&old)),
        write("mismatch", &mismatch, review(&mismatch))
    ]))
    .contains("previous metadata"));

    old["previous"][0]["contract_revision"] = json!(2);
    assert!(reject(json!([write("other-prior", &old, review(&old)), b])).contains("another batch"));

    // Stress only the batch boundary, using distinct public fixture keys for the same verified span.
    let mut large = plan.clone();
    let mut declarations = Vec::new();
    let mut parts = Vec::new();
    for (name, range) in [("bulk", 0..256), ("tail", 256..257)] {
        let mut entries = Vec::new();
        let mut approvals = Vec::new();
        for i in range {
            let id = format!("health.metric{i}");
            let mut field = last["entries"][0].clone();
            field["id"] = json!(id);
            entries.push(field);
            let mut d = review(&last)["decisions"][0].clone();
            d["id"] = json!(id);
            approvals.push(d);
            declarations.push(json!({"key":id,"id":i+1,"kind":"field_offset","domain":"stats","contract_revision":1,"status":"available","owner":"Health","width":4}));
        }
        let mut batch = last.clone();
        batch["entries"] = json!(entries);
        parts.push(write(
            name,
            &batch,
            json!({"schema":1,"decisions":approvals}),
        ));
    }
    large["symbols"] = json!(declarations);
    compile(json!(parts), "large-set", large, &[]).unwrap();
    let output: Value =
        serde_json::from_slice(&fs::read(root.join("large-set/manifest.json")).unwrap()).unwrap();
    assert_eq!(output["symbols"].as_array().unwrap().len(), 257);
}

// D corrects a review on build C without a new harvest or migration.
fn restore_same_build(
    root: &std::path::Path,
    save: Option<&std::path::Path>,
    project: &std::path::Path,
    exe_path: &std::path::Path,
    setter: u32,
) {
    use sledgehammer_discover::address_db::AddressDb;
    use sledgehammer_scan::package::{Package, Requirements};
    use std::process::Command;
    let dest = save.unwrap_or(root).join("D");
    fs::create_dir(&dest).unwrap();
    let read_json =
        |path: PathBuf| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
    let c = root.join("3");
    let db_path = root.join("3.json");
    let db: AddressDb = serde_json::from_slice(&fs::read(&db_path).unwrap()).unwrap();
    let exe = fs::read(exe_path).unwrap();
    assert_eq!(db.build, file_sha256(&exe));
    let selection_path = root.join("selection");
    let selection = fs::read(&selection_path).unwrap();
    let c_manifest = fs::read(c.join("manifest.json")).unwrap();
    let mut decisions = review(&serde_json::from_slice(&selection).unwrap());
    let replay = decisions.clone();
    for d in decisions["decisions"].as_array_mut().unwrap() {
        if d["id"] == IDS[1] {
            d["reopens_parent_sha256"] = json!(file_sha256(&c_manifest));
        }
        d["reviewer"] = json!("independent fixture verifier");
        d["rationale"]=json!("Rechecked the generated receiver and output stores against C and confirmed the new field displacement.");
    }
    let review_bytes = decisions.to_string();
    let bundle = export_review(project, &exe, &selection, review_bytes.as_bytes(), None).unwrap();
    assert_eq!(bundle["rejected"], json!([]));
    fs::write(dest.join("review.json"), &review_bytes).unwrap();
    fs::write(dest.join("bundle.json"), bundle.to_string()).unwrap();

    let mut plan = read_json(root.join("valid-plan"));
    plan["release"] = json!(4);
    plan["parent_sha256"] = json!(file_sha256(&c_manifest));
    plan["review_sha256"] = json!(file_sha256(review_bytes.as_bytes()));
    let old = read_json(root.join("2/manifest.json"));
    let commitment = &old["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == IDS[1])
        .unwrap()["record_sha256"];
    let previous = db
        .functions
        .iter()
        .find(|r| {
            r.quarantined
                && *commitment
                    == file_sha256(
                        json!(["demo.health", "function", r.id])
                            .to_string()
                            .as_bytes(),
                    )
        })
        .unwrap();
    let active = db
        .functions
        .iter()
        .find(|r| !r.quarantined && r.rva == setter)
        .unwrap();
    for s in plan["symbols"].as_array_mut().unwrap() {
        if s["key"] == IDS[0] {
            s["replaces_record"] = Value::Null;
        }
        if s["key"] == IDS[1] {
            assert_eq!(s["status"], "held");
            s["status"] = json!("available");
            s["record"] = json!(active.id);
            s["replaces_record"] = json!(previous.id);
        }
    }
    fs::write(dest.join("plan.json"), plan.to_string()).unwrap();
    let package = dest.join("package");
    let discover = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let invoke = |inputs: &std::path::Path| {
        Command::new(discover)
            .arg("compile-package")
            .arg("--project")
            .arg(project)
            .arg("--exe")
            .arg(exe_path)
            .arg("--selection")
            .arg(&selection_path)
            .arg("--review")
            .arg(inputs.join("review.json"))
            .arg("--plan")
            .arg(inputs.join("plan.json"))
            .arg("--db")
            .arg(&db_path)
            .arg("--parent")
            .arg(&c)
            .arg("--parent-db")
            .arg(&db_path)
            .arg("--out")
            .arg(&package)
            .output()
            .unwrap()
    };
    let mut wrong = decisions.clone();
    wrong["decisions"][1]["reopens_parent_sha256"] = json!("0".repeat(64));
    let mut extra = decisions.clone();
    extra["decisions"][0]["reopens_parent_sha256"] = plan["parent_sha256"].clone();
    let mut malformed = decisions.clone();
    malformed["decisions"][1]["reopens_parent_sha256"] = json!("A".repeat(64));
    assert!(export_review(
        project,
        &exe,
        &selection,
        malformed.to_string().as_bytes(),
        None
    )
    .is_err());
    assert_eq!(
        replay.to_string(),
        fs::read_to_string(root.join("review")).unwrap()
    );
    for (label, bad) in [
        ("replay", replay),
        ("wrong-parent", wrong),
        ("unexpected", extra),
    ] {
        let inputs = root.join(label);
        fs::create_dir(&inputs).unwrap();
        let mut pinned = plan.clone();
        pinned["review_sha256"] = json!(file_sha256(bad.to_string().as_bytes()));
        fs::write(inputs.join("review.json"), bad.to_string()).unwrap();
        fs::write(inputs.join("plan.json"), pinned.to_string()).unwrap();
        let failure = invoke(&inputs);
        assert_eq!(failure.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&failure.stderr).contains("reopens_parent_sha256"));
        assert!(failure.stdout.is_empty() && !package.exists());
    }
    let compile = invoke(&dest);
    assert!(compile.status.success(), "{compile:?}");
    let client = root.join("client.json");
    pilot_drill(&package, exe_path, &client, Some(&c), 4);
    let req: Requirements = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    let restored = Package::open(
        &fs::read(package.join("manifest.json")).unwrap(),
        &fs::read(package.join("table.shrt")).unwrap(),
        &req.library,
        &db.build,
    )
    .unwrap();
    let held = restored
        .open_parent(&c_manifest, &fs::read(c.join("table.shrt")).unwrap())
        .unwrap();
    let dep = &req.features[1].dependencies[0];
    assert_eq!(held.lookup(&req.library, dep), Err("held"));
    assert_eq!(restored.lookup(&req.library, dep), Ok(setter));
    assert_eq!(
        restored.manifest().database_sha256,
        held.manifest().database_sha256
    );
    let check = Command::new(discover)
        .arg("check-package")
        .arg("--package")
        .arg(&package)
        .arg("--exe")
        .arg(exe_path)
        .arg("--requirements")
        .arg(client)
        .arg("--compare-parent")
        .arg(&c)
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");
    let report: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["impact"]["previous_build"], db.build);
    let row = report["impact"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == IDS[1])
        .unwrap();
    assert_eq!(row["change"], "restored");
    assert_eq!(row["enabled"], true);
}

fn pilot_drill(
    dir: &std::path::Path,
    exe: &std::path::Path,
    requirements: &std::path::Path,
    parent: Option<&std::path::Path>,
    release: u32,
) {
    // Oracle constants come from the fixture layout, never from the package.
    let mut answers = json!({"schema":"sledgehammer.pilot-answers/1","library":"demo.health",
        "build":file_sha256(&fs::read(exe).unwrap()),"answers":[
        {"id":90,"kind":"function","location":if release==1{4096}else{4160}},
        {"id":91,"kind":"function","location":if release==1{4160}else{4224}},
        {"id":75,"kind":"field_offset","location":if release<3{32}else{40}}]});
    if release > 1 {
        answers["active_review_seconds"] = json!(120);
        answers["time_to_package_seconds"] = json!(3600);
    }
    let path = requirements.with_extension("answers");
    let run = |doc: &Value, expected: i32, prior: Option<&std::path::Path>| {
        fs::write(&path, doc.to_string()).unwrap();
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"));
        cmd.arg("check-package")
            .arg("--package")
            .arg(dir)
            .arg("--exe")
            .arg(exe)
            .arg("--requirements")
            .arg(requirements)
            .arg("--pilot-score")
            .arg(&path);
        if let Some(previous) = prior {
            cmd.arg("--compare-parent").arg(previous);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        if expected == 1 {
            assert!(out.stdout.is_empty());
            return Value::Null;
        }
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    if release == 1 {
        for (key, value) in [
            ("library", json!("foreign")),
            ("build", json!("0".repeat(64))),
            ("correct", json!(99)),
        ] {
            let mut bad = answers.clone();
            bad[key] = value;
            run(&bad, 1, None);
        }
        for (key, value) in [
            ("id", json!(0)),
            ("id", json!(91)),
            ("id", json!(400)),
            ("kind", json!("data")),
            ("location", json!(-1)),
        ] {
            let mut bad = answers.clone();
            bad["answers"][0][key] = value;
            run(&bad, 1, None);
        }
        let mut wrong = answers.clone();
        wrong["answers"][0]["location"] = json!(4160);
        assert_eq!(run(&wrong, 2, None)["bindings"]["wrong"], 1);
        let mut partial = answers.clone();
        partial["answers"].as_array_mut().unwrap().pop();
        assert_eq!(run(&partial, 2, None)["bindings"]["unscored"], 1);
    }
    if release == 4 {
        run(&answers, 1, Some(dir));
        let mut untimed = answers.clone();
        untimed["active_review_seconds"] = Value::Null;
        assert!(run(&untimed, 0, parent)["review_seconds_per_restored_feature"].is_null());
    }
    let held = u32::from(release == 3);
    let result = run(&answers, if release == 3 { 2 } else { 0 }, parent);
    // Exact allowlist of aggregate keys and values also catches leaked client or release details.
    assert_eq!(
        result,
        json!({
            "schema":"sledgehammer.pilot-score/1","trust_mode":"unsigned",
            "bindings":{"correct":3-held,"wrong":0,"unscored":0,"held":held,"retired":u32::from(release>1)},
            "required":{"available":4-held,"requested":4},"optional":{"available":0,"requested":1},
            "features":{"enabled":3-held,"requested":3,"restored":parent.map(|_|u32::from(release==4))},
            "active_review_seconds":(release>1).then_some(120),"time_to_package_seconds":(release>1).then_some(3600),
            "review_seconds_per_restored_feature":(release==4).then_some(120.0)
        })
    );
}
