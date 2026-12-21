//! Audit only generated modules and a synthetic observation exchange.
use std::{collections::BTreeMap, fs, path::PathBuf};

use serde_json::json;
use sledgehammer_discover::{
    audit::{audit, review, Critique, Kind, Outcome, Proposal},
    naming::file_sha256,
    project::{index, IndexOptions, Project},
};
use sledgehammer_scan::testing::call_graph_game;

struct Fixture {
    _temp: tempfile::TempDir,
    out: PathBuf,
    exe: Vec<u8>,
    dll: Vec<u8>,
    ids: BTreeMap<String, String>,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("game");
        let out = temp.path().join("project");
        let exchange = temp.path().join("exchange.json");
        fs::create_dir(&root).unwrap();
        let exe = call_graph_game().file;
        let mut dll = exe.clone();
        dll.extend_from_slice(b"secondary");
        fs::write(root.join("main.exe"), &exe).unwrap();
        fs::write(root.join("other.dll"), &dll).unwrap();
        fs::write(root.join("one.csv"), b"one").unwrap();
        fs::write(root.join("two.csv"), b"two").unwrap();
        let one = file_sha256(b"one");
        let two = file_sha256(b"two");
        let main = file_sha256(&exe);
        let other = file_sha256(&dll);
        let subject = format!("{main}+0x1ABC");
        let source = |id, kind, locator, sha, reader| {
            json!({
                "id":id, "kind":kind, "locator":locator, "sha256":sha,
                "reader":reader,"version":"1","domain":"demo"
            })
        };
        let record = |id, source, subject: &str, predicate, object: &str, scope: &str| {
            json!({
                "id":id, "source":source, "subject":subject, "predicate":predicate,
                "object":object, "scope":scope
            })
        };
        let doc = json!({
            "schema":"sledgehammer.observations/1","fixture":false,"build":main,
            "sources":[
                source("a","access","main.exe",&main,"reader"),
                source("m","access","main.exe",&main,"model.example"),
                source("r","registration","main.exe",&main,"reader"),
                source("b","access","other.dll",&other,"reader"),
                source("c","content","one.csv",&one,"reader"),
                source("d","content","two.csv",&two,"reader")
            ],
            "records":[
                record("1","a",&subject,"writes","state+0x4:u16",&main),
                record("2","r","0x1","routes_to",&subject,"demo.u16"),
                record("3","r","0x1","routes_to",&format!("{main}+0x1ABB"),"demo.u16"),
                record("4","a",&subject,"unrecognized","label",&main),
                record("5","m",&subject,"reads","model+0x8:u16",&main),
                record("6","b",&format!("{other}+0x1ABC"),"reads","other+0x4:u16",&other),
                record("7","c","act","uses_selector","0x1","demo.u16"),
                record("8","c","local","requests","act","demo"),
                record("9","d","foreign","requests","act","demo")
            ]
        });
        fs::write(&exchange, doc.to_string()).unwrap();
        index(
            &root,
            &out,
            &IndexOptions {
                observations: Some(exchange),
                ..Default::default()
            },
        )
        .unwrap();
        let set = Project::open(&out).unwrap().observations(&out).unwrap();
        let ids = set
            .records()
            .iter()
            .map(|r| {
                (
                    if r.predicate == "requests" {
                        r.subject.clone()
                    } else {
                        r.object.clone()
                    },
                    r.id.clone(),
                )
            })
            .collect();
        Self {
            _temp: temp,
            out,
            exe,
            dll,
            ids,
        }
    }

    fn proposal(&self, module: &[u8], object: &str) -> Proposal {
        serde_json::from_value(json!({
            "subject":format!("{}+0x00001abc",file_sha256(module)),
            "status":"inferred_role","label":"Update","support":[self.ids[object]]
        }))
        .unwrap()
    }
}

#[test]
fn equivalent_spellings_cannot_hide_selector_or_field_conflicts() {
    let f = Fixture::new();
    let mut p = f.proposal(&f.exe, "state+0x4:u16");
    p.fields = vec!["state+0x4:u32".into(), "model+0x8:u16".into()];
    let result = audit(&f.out, None, &p).unwrap();
    assert_eq!(result.outcome, Outcome::NeedsEvidence);
    assert_eq!(
        result.issues.iter().map(|i| i.kind).collect::<Vec<_>>(),
        vec![
            Kind::DuplicateSelector,
            Kind::IncompatibleField,
            Kind::UnobservedField
        ]
    );
    p.subject = format!("{}+0x1ABC", file_sha256(&f.exe));
    assert_eq!(result, audit(&f.out, None, &p).unwrap());
    p.fields = vec!["state+0x7FFFFFFFFFFFFFFF:u64".into(), "state+0x4:f8".into()];
    assert_eq!(
        audit(&f.out, None, &p)
            .unwrap()
            .issues
            .iter()
            .filter(|i| i.kind == Kind::BadField)
            .count(),
        2
    );
}

#[test]
fn indexed_secondary_requires_its_own_signature_bytes() {
    let f = Fixture::new();
    let mut p = f.proposal(&f.dll, "other+0x4:u16");
    assert_eq!(
        audit(&f.out, None, &p).unwrap().outcome,
        Outcome::ConsistentWithPacket
    );
    p.signature = Some("fn(ptr)".into());
    let result = audit(&f.out, Some(&f.exe), &p).unwrap();
    assert_eq!(result.outcome, Outcome::NeedsEvidence);
    assert_eq!(result.issues[0].kind, Kind::UncheckedSignature);
    assert!(audit(&f.out, Some(&f.dll), &p).is_ok());
    p.signature = Some("invalid".into());
    assert_eq!(
        audit(&f.out, None, &p).unwrap().issues[0].kind,
        Kind::BadSignature
    );
    p.subject = format!("{}+0x+1", file_sha256(&f.dll));
    assert_eq!(
        audit(&f.out, None, &p).unwrap().issues[0].kind,
        Kind::Malformed
    );
}

#[test]
fn review_checks_each_fact_and_the_audited_revision() {
    let f = Fixture::new();
    let mut p = f.proposal(&f.dll, "other+0x4:u16");
    let original = audit(&f.out, None, &p).unwrap();
    let critic = |facts| Critique {
        subject: p.subject.clone(),
        outcome: Outcome::Contradicted,
        facts,
        reason: "conflicting field".into(),
        next_observation: None,
    };
    let r = review(
        &f.out,
        original.clone(),
        vec![
            critic(vec![]),
            critic(vec![f.ids["state+0x4:u16"].clone()]),
            critic(vec![f.ids["model+0x8:u16"].clone()]),
        ],
    )
    .unwrap();
    assert_eq!(r.rejected.len(), 3);
    assert_eq!(r.outcome, Outcome::NeedsEvidence);
    let mut stale = original;
    stale.revision = "0".repeat(64);
    assert!(review(&f.out, stale, vec![]).is_err());
    p = f.proposal(&f.exe, "state+0x4:u16");
    p.support.push(f.ids["label"].clone());
    p.against = vec![f.ids["model+0x8:u16"].clone(); 2];
    let a = audit(&f.out, None, &p).unwrap();
    for kind in [
        Kind::UnrelatedEvidence,
        Kind::ModelEvidence,
        Kind::CopiedEvidence,
    ] {
        assert!(a.issues.iter().any(|i| i.kind == kind), "{a:?}");
    }
}

#[test]
fn matching_action_names_do_not_join_unrelated_packages() {
    let f = Fixture::new();
    let mut p = f.proposal(&f.exe, "state+0x4:u16");
    p.support.push(f.ids["local"].clone());
    p.support.push(f.ids["foreign"].clone());
    let result = audit(&f.out, None, &p).unwrap();
    let unrelated: Vec<_> = result
        .issues
        .iter()
        .filter(|i| i.kind == Kind::UnrelatedEvidence)
        .flat_map(|i| i.facts.iter())
        .collect();
    assert_eq!(unrelated, vec![&f.ids["foreign"]]);
}
