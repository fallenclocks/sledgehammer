//! Exercise the private export bundle against a generated installation.
use std::fs;
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::naming::{file_sha256, NAME_BOOK_FORMAT};
use sledgehammer_discover::project::{index, IndexOptions, Project};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA};

struct Fixture {
    dir: tempfile::TempDir,
    selection: Value,
    review: Value,
}

fn locator(pattern: &str) -> Value {
    json!({"kind":"pattern", "pattern":pattern, "rip":{"disp_at":3,"insn_len":7}})
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("install");
        let project = dir.path().join("project");
        fs::create_dir(&install).unwrap();
        let counter = section_rva(1);
        let mut code = Blob::code(section_rva(0), 128);
        code.put_mov_rax_rip(0, counter);
        code.put_lea_rcx(7, counter + 8);
        code.put(14, &[0xc3]);
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, code.bytes)
            .section(".data", SCN_DATA, vec![0; 32])
            .build_file();
        fs::write(install.join("game.exe"), &file).unwrap();
        index(&install, &project, &IndexOptions::default()).unwrap();
        let revision = Project::open(&project).unwrap().revision;
        let selection = json!({
            "schema":1, "build":file_sha256(&file), "revision":revision,
            "entries":[{
                "id":"demo.counter", "kind":"data", "expected":counter,
                "signatures":[locator("48 8B 05 ?? ?? ?? ??")]
            }]
        });
        let review = json!({
            "schema":1, "selection_sha256":file_sha256(&serde_json::to_vec(&selection).unwrap()),
            "decisions":[{
                "id":"demo.counter", "reviewer":"lab", "contract_revision":1,
                "decision":"approve", "basis":"independent_fixture",
                "rationale":"counter verified against lab truth",
                "alternatives":"not the separate display value"
            }]
        });
        Self {
            dir,
            selection,
            review,
        }
    }

    fn refresh_digest(&mut self) {
        self.review["selection_sha256"] =
            json!(file_sha256(&serde_json::to_vec(&self.selection).unwrap()));
    }

    fn run(&self, expected_code: i32) -> Value {
        let root = self.dir.path();
        fs::write(root.join("selection.json"), self.selection.to_string()).unwrap();
        fs::write(root.join("review.json"), self.review.to_string()).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"));
        cmd.current_dir(root).args([
            "export-review",
            "--project",
            "project",
            "--exe",
            "install/game.exe",
            "--selection",
            "selection.json",
            "--review",
            "review.json",
        ]);
        if root.join("names.json").exists() {
            cmd.args(["--names", "names.json"]);
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(expected_code), "{output:?}");
        if expected_code == 1 {
            assert!(output.stdout.is_empty(), "{output:?}");
            return Value::Null;
        }
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn withheld(&self) -> String {
        let bundle = self.run(2);
        assert_eq!(bundle["candidates"], json!([]));
        assert_eq!(bundle["rejected"][0]["id"], "demo.counter");
        let reason = bundle["rejected"][0]["reason"].as_str().unwrap();
        assert!(!reason.is_empty());
        reason.to_owned()
    }
}

#[test]
fn report_keeps_independent_decisions_separate_from_withheld_entries() {
    let mut fx = Fixture::new();
    for (code, status) in [(0, "reviewed"), (2, "withheld")] {
        fx.run(code);
        let root = fx.dir.path();
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .current_dir(root)
            .args([
                "run",
                "install",
                "--out",
                "project",
                "--resume",
                "--selection",
                "selection.json",
                "--review",
                "review.json",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let path = root.join(result["report"]["manifest"].as_str().unwrap());
        let manifest: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(manifest["kinds"]["review"], 1);
        assert!(manifest["statuses"]
            .as_array()
            .unwrap()
            .contains(&json!(status)));
        fx.review["decisions"] = json!([]);
    }
}

#[test]
fn reviewed_data_requires_agreement_of_every_approved_locator() {
    let mut fx = Fixture::new();
    let bundle = fx.run(0);
    assert_eq!(bundle["rejected"], json!([]));
    assert_eq!(bundle["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(bundle["candidates"][0]["id"], "demo.counter");

    fx.selection["entries"][0]["signatures"]
        .as_array_mut()
        .unwrap()
        .push(locator("48 8D 0D ?? ?? ?? ??"));
    fx.refresh_digest();
    assert!(fx.withheld().contains("disagree"));
}

#[test]
fn invalid_selection_identity_and_stale_name_book_abort_export() {
    let mut fx = Fixture::new();
    fx.selection["entries"][0]["expected"] = json!(section_rva(1) + 8);
    fx.run(1);

    let mut fx = Fixture::new();
    let duplicate = fx.selection["entries"][0].clone();
    fx.selection["entries"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    fx.refresh_digest();
    fx.run(1);

    let fx = Fixture::new();
    let book = json!({"format":NAME_BOOK_FORMAT, "exe_sha256":"ab".repeat(32), "names":{}});
    fs::write(fx.dir.path().join("names.json"), book.to_string()).unwrap();
    fx.run(1);
}

#[test]
fn presentation_and_missing_review_cannot_approve_an_address() {
    let mut fx = Fixture::new();
    fx.review["decisions"][0]["basis"] = json!("presentation");
    fx.withheld();
    fx.review["decisions"] = json!([]);
    fx.withheld();
}

#[test]
fn a_prior_location_neither_grants_approval_nor_allows_a_contract_rollback() {
    let mut fx = Fixture::new();
    fx.selection["previous"] = json!([
        {"id":"demo.counter","expected":1,"kind":"data","contract_revision":1},
        {"id":"demo.other","expected":2,"kind":"data","contract_revision":1}
    ]);
    fx.refresh_digest();
    assert_eq!(
        fx.run(0)["diff"],
        json!({"demo.counter":"moved","demo.other":"unselected"})
    );
    fx.selection["previous"][0]["contract_revision"] = json!(2);
    fx.refresh_digest();
    assert!(fx.withheld().contains("regressed"));
    fx.review["decisions"] = json!([]);
    fx.withheld();
}

#[test]
fn reviewed_float_output_needs_the_actual_destination_and_no_conflicting_span() {
    use sledgehammer_discover::export::export_review;
    use sledgehammer_scan::testing::SCN_RDATA;
    let dir = tempfile::tempdir().unwrap();
    let install = dir.path().join("input");
    let out = dir.path().join("project");
    fs::create_dir(&install).unwrap();
    let mut code = Blob::code(section_rva(0), 128);
    // A generated wrapper copying a four-byte value into its second argument.
    code.put(0, &[0x8b, 0x41, 0x20, 0x89, 0x02, 0xc3]);
    let mut pdata = Blob::data(section_rva(1), 128);
    let unwind = pdata.put(32, &[1, 0, 0, 0]);
    pdata.put_u32(0, code.rva);
    pdata.put_u32(4, code.rva + 6);
    pdata.put_u32(8, unwind);
    let exe = PeBuilder::new()
        .data_directory(3, pdata.rva, 12)
        .section(".text", SCN_CODE, code.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .build_file();
    fs::write(install.join("sample.exe"), &exe).unwrap();
    let sha = file_sha256(&exe);
    let subject = format!("{sha}+0x{:X}", section_rva(0));
    let path = dir.path().join("facts.json");
    let contract = json!({"receiver":{"instance":"Sample"},"parameters":["ptr","ptr"],"return_transport":{"output":{"index":1,"value":"f32"}},"lifetime":"call","thread":"main","phase":"update","error_path":"infallible","state_effect":"read_only"});
    let check = |conflict: bool, proposed: &Value, signature: &str| {
        let read = |id: &str, key: &str| json!({"id":id,"source":"access","predicate":"reads","subject":subject,"object":key,"scope":sha});
        let mut records = vec![read("read", "Sample+0x20:u32")];
        if conflict {
            records.push(read("conflict", "Sample+0x22:u16"));
        }
        let doc = json!({"schema":"sledgehammer.observations/1","fixture":false,"build":sha,"sources":[{"id":"access","kind":"access","locator":"sample.exe","sha256":sha,"reader":"fixture","version":"1","domain":"lab"}],"records":records});
        fs::write(&path, doc.to_string()).unwrap();
        index(
            &install,
            &out,
            &IndexOptions {
                observations: Some(path.clone()),
                ..IndexOptions::default()
            },
        )
        .unwrap();
        let project = Project::open(&out).unwrap();
        let facts = project.observations(&out).unwrap();
        let id = &facts
            .records()
            .iter()
            .find(|r| r.object == "Sample+0x20:u32")
            .unwrap()
            .id;
        let selection=json!({"schema":1,"build":sha,"revision":project.revision,"entries":[
            {"id":"sample.read","kind":"function","expected":section_rva(0),"signatures":[{"kind":"pattern","pattern":"8B 41 20 89 02 C3"}],"proposal":{"subject":subject,"status":"inferred_role","label":"ReadSample","support":[id],"fields":["Sample+0x20:u32"],"signature":signature},"proposed":proposed},
            {"id":"sample.value","kind":"field_offset","expected":32,"owner":"Sample","scalar":"u32","signatures":[{"kind":"field_disp","pattern":"8B 41 ?? 89 02 C3","disp_at":2,"size":1}]}
        ]}).to_string();
        let decision = |id: &str, reference: &Value| json!({"id":id,"reviewer":"lab","decision":"approve","contract_revision":1,"basis":"independent_fixture","rationale":"fixture declaration","alternatives":"separate output from state","reviewed":reference});
        let review = json!({"schema":1,"selection_sha256":file_sha256(selection.as_bytes()),"decisions":[decision("sample.read",&contract),decision("sample.value",&Value::Null)]});
        export_review(
            &out,
            &exe,
            selection.as_bytes(),
            review.to_string().as_bytes(),
            None,
        )
        .unwrap()
    };
    let good = check(false, &contract, "fn(ptr, ptr)");
    assert_eq!(good["rejected"], json!([]), "{good}");
    let mut direct = contract.clone();
    direct["return_transport"] = json!({"direct":"f32"});
    assert_eq!(
        check(false, &direct, "fn(ptr, ptr) -> f32")["rejected"][0]["id"],
        "sample.read"
    );
    assert_eq!(
        check(true, &contract, "fn(ptr, ptr)")["candidates"],
        json!([])
    );
}
