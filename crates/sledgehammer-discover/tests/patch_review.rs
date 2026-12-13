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
        let out = dir.path().join("project");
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
            fs::create_dir(&path).unwrap();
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
