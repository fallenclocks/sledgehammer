//! One generated choice traced from content to a field write, offline.
//!
//! The exchange given to `run` holds only content facts. The registration,
//! call and write facts are derived by [`trace::derive`] from the project's
//! own indexed module object. Two inputs have no independent source in the
//! index today and are passed explicitly: which registrar serves which
//! registry scope, and each handler's argument roles.
//! Everything is synthetic. Nothing here reads a real installation.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::{
    access::{Argument, Origin, Role},
    audit,
    catalog::EntryName,
    module_index::ModuleIndex,
    naming::file_sha256,
    observations::{Inventory, Observations, VerifiedSource},
    project::Project,
    trace::{
        self, Binding, Claim, Decision, Derived, Inference, Reason, Route, Signature, Unresolved,
        Write,
    },
};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::Rva;

const TEXT: u32 = section_rva(0);
const QUEST_SETUP: u32 = TEXT + 0x100;
const UI_SETUP: u32 = TEXT + 0x200;
const QUEST_REGISTRAR: u32 = TEXT + 0x800;
const UI_REGISTRAR: u32 = TEXT + 0x810;
const HELPER: u32 = TEXT + 0xA00;
const REUSE: u32 = TEXT + 0xA40;
const FLOAT: u32 = TEXT + 0xA80;
/// Opaque selector values, shared by both registries on purpose.
const KEY: u32 = 0xA55A_0000;
const CHOSEN: u32 = 3;
const SELECTOR: &str = "0xA55A0003";
const FIELD: &str = "quest_instance+0x28:u16";
const VIEW: &str = "journal_view+0x28:u16";

/// The owner `run` names for the chosen handler's object.
fn run_owner() -> String {
    format!("quest_vm.h{:X}.arg0", quest_handler(CHOSEN))
}

fn run_field() -> String {
    format!("{}+0x28:u16", run_owner())
}

/// The same eight selector values in both registries.
fn shared(i: u32) -> u32 {
    KEY + i
}

/// The UI registry shares only the chosen value with the quest registry.
fn distinct(i: u32) -> u32 {
    if i == CHOSEN {
        KEY + i
    } else {
        0x5AA5_0000 + i
    }
}

fn quest_handler(i: u32) -> u32 {
    TEXT + 0x900 + i * 16
}

fn ui_handler(i: u32) -> u32 {
    TEXT + 0x980 + i * 16
}

/// Append an instruction whose last four bytes are a displacement to `target`.
fn relative(code: &mut Vec<u8>, start: u32, opcode: &[u8], target: u32) {
    code.extend_from_slice(opcode);
    let next = start + code.len() as u32 + 4;
    code.extend_from_slice(&target.wrapping_sub(next).to_le_bytes());
}

/// Eight direct registrations establish the registrar and its argument layout.
fn setup(start: u32, registrar: u32, handler: fn(u32) -> u32, key: fn(u32) -> u32) -> Vec<u8> {
    let mut code = Vec::new();
    for i in 0..8 {
        code.push(0xB9); // mov ecx, key
        code.extend_from_slice(&key(i).to_le_bytes());
        relative(&mut code, start, &[0x48, 0x8D, 0x15], handler(i)); // lea rdx, handler
        relative(&mut code, start, &[0xE8], registrar);
    }
    code.push(0xC3);
    code
}

/// A generated module with a quest registry and a journal UI registry. The
/// chosen quest handler calls a helper that stores a u16 into its object
/// argument. The other quest handlers read a field of that same argument.
/// Every UI handler copies a field from its first argument into an output
/// view in its second, which must never count as a state write.
fn module(ui_key: fn(u32) -> u32) -> Vec<u8> {
    module_with(ui_key, false)
}

/// `write_only` makes every quest handler but the chosen one store through
/// its second argument and never read: an output buffer, not state.
fn module_with(ui_key: fn(u32) -> u32, write_only: bool) -> Vec<u8> {
    let mut text = Blob::code(TEXT, 0x1000);
    let quest = setup(QUEST_SETUP, QUEST_REGISTRAR, quest_handler, shared);
    let ui = setup(UI_SETUP, UI_REGISTRAR, ui_handler, ui_key);
    text.put((QUEST_SETUP - TEXT) as usize, &quest);
    text.put((UI_SETUP - TEXT) as usize, &ui);
    text.put((QUEST_REGISTRAR - TEXT) as usize, &[0xC3]);
    text.put((UI_REGISTRAR - TEXT) as usize, &[0xC3]);
    let mut ranges = vec![(QUEST_SETUP, quest.len()), (UI_SETUP, ui.len())];
    for i in 0..8 {
        let at = quest_handler(i);
        let body = if i == CHOSEN {
            let mut call = Vec::new();
            relative(&mut call, at, &[0xE8], HELPER); // call helper
            call.push(0xC3);
            call
        } else if write_only {
            // mov [rdx+0x28],ax; ret
            vec![0x66, 0x89, 0x42, 0x28, 0xC3]
        } else {
            // mov eax,[rcx+0x40+4*i]; ret
            vec![0x8B, 0x41, 0x40 + 4 * i as u8, 0xC3]
        };
        text.put((at - TEXT) as usize, &body);
        ranges.push((at, body.len()));
    }
    for i in 0..8 {
        // mov ax,[rcx+0x28]; mov [rdx+0x28],ax; ret
        let copy = [0x66, 0x8B, 0x41, 0x28, 0x66, 0x89, 0x42, 0x28, 0xC3];
        text.put((ui_handler(i) - TEXT) as usize, &copy);
        ranges.push((ui_handler(i), copy.len()));
    }
    // mov [rcx+0x28],dx; ret
    let store = [0x66, 0x89, 0x51, 0x28, 0xC3];
    text.put((HELPER - TEXT) as usize, &store);
    ranges.push((HELPER, store.len()));
    // One register reused for two owners, for dataflow slices:
    // mov rax,rcx; mov edx,[rax+8]; mov rax,r8; mov [rax+4],edx; ret
    let reuse = [
        0x48, 0x89, 0xC8, 0x8B, 0x50, 0x08, 0x4C, 0x89, 0xC0, 0x89, 0x50, 0x04, 0xC3,
    ];
    text.put((REUSE - TEXT) as usize, &reuse);
    ranges.push((REUSE, reuse.len()));
    // A receiver and a float in the second position: movss [rcx+0x10],xmm1; ret
    let float = [0xF3, 0x0F, 0x11, 0x49, 0x10, 0xC3];
    text.put((FLOAT - TEXT) as usize, &float);
    ranges.push((FLOAT, float.len()));

    let mut pdata = Blob::data(section_rva(1), 0x200);
    let unwind = pdata.put(0x1C0, &[1, 0, 0, 0]);
    for (n, &(begin, len)) in ranges.iter().enumerate() {
        pdata.put_u32(n * 12, begin);
        pdata.put_u32(n * 12 + 4, begin + len as u32);
        pdata.put_u32(n * 12 + 8, unwind);
    }
    PeBuilder::new()
        .data_directory(3, pdata.rva, (ranges.len() * 12) as u32)
        .section(".text", SCN_CODE, text.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .build_file()
}

const CONTENT: &[u8] = b"choice.7,action.advance\nchoice.10,action.read_entry,record.entry.7\n";
const CATALOG: &[u8] = b"action.0..action.7 use quest selectors 0..7\n";

struct Fixture {
    tmp: tempfile::TempDir,
    exe: Vec<u8>,
    build: String,
    /// The pack also declares the other seven quest actions and selectors.
    catalog: bool,
    pack: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        Self::with(shared, false)
    }

    fn with(ui_key: fn(u32) -> u32, catalog: bool) -> Self {
        Self::from_module(module(ui_key), catalog)
    }

    fn from_module(exe: Vec<u8>, catalog: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("install");
        fs::create_dir(&root).unwrap();
        let mut pack = CONTENT.to_vec();
        if catalog {
            pack.extend_from_slice(CATALOG);
        }
        fs::write(root.join("game.exe"), &exe).unwrap();
        fs::write(root.join("choices.csv"), &pack).unwrap();
        let build = file_sha256(&exe);
        Self {
            tmp,
            exe,
            build,
            catalog,
            pack,
        }
    }

    fn project(&self) -> PathBuf {
        self.tmp.path().join("project")
    }

    fn revision(&self) -> PathBuf {
        let manifest = read_json(&self.project().join("project.json"));
        self.project()
            .join("revisions")
            .join(manifest["revision"].as_str().unwrap())
    }

    fn cli(&self, args: &[&str]) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .current_dir(self.tmp.path())
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Run with this exchange. Only the first run may omit `--resume`.
    fn run(&self, doc: &Value, resume: bool) -> Value {
        let path = self.tmp.path().join("exchange.json");
        fs::write(&path, serde_json::to_vec(doc).unwrap()).unwrap();
        let mut args = vec![
            "run",
            "install",
            "--out",
            "project",
            "--observations",
            "exchange.json",
        ];
        if resume {
            args.push("--resume");
        }
        self.cli(&args)
    }

    fn explain(&self, query: &str) -> Value {
        self.cli(&["explain", "--project", "project", "--query", query])
    }

    fn candidates(&self) -> BTreeMap<String, Value> {
        let doc = read_json(&self.revision().join("candidates.json"));
        assert_eq!(doc["main_sha256"], self.build);
        doc["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                assert_eq!(q["exportable"], false);
                (
                    q["query"].as_str().unwrap().to_owned(),
                    q["outcome"].clone(),
                )
            })
            .collect()
    }

    fn inventory(&self) -> Inventory {
        Inventory::from([
            (
                "game.exe".to_owned(),
                VerifiedSource {
                    sha256: self.build.clone(),
                    is_module: true,
                },
            ),
            (
                "choices.csv".to_owned(),
                VerifiedSource {
                    sha256: file_sha256(&self.pack),
                    is_module: false,
                },
            ),
        ])
    }

    fn parse(&self, doc: &Value) -> Observations {
        Observations::read(doc.to_string().as_bytes(), &self.build, &self.inventory()).unwrap()
    }

    /// The module as the project stored it, checked against its object name.
    fn indexed(&self) -> ModuleIndex {
        let mut found = Vec::new();
        for entry in fs::read_dir(self.project().join("objects")).unwrap() {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            assert_eq!(
                file_sha256(&bytes),
                path.file_name().unwrap().to_str().unwrap()
            );
            let module: ModuleIndex = serde_json::from_slice(&bytes).unwrap();
            if module.sha256 == self.build {
                found.push(module);
            }
        }
        assert_eq!(found.len(), 1);
        found.pop().unwrap()
    }

    /// Content facts only. No route, call or write is supplied.
    fn content(&self) -> Value {
        let mut doc = json!({
            "schema": "sledgehammer.observations/1", "fixture": false, "build": self.build,
            "sources": [
                {"id":"pack", "kind":"content", "locator":"choices.csv",
                 "sha256":file_sha256(&self.pack), "reader":"sample", "version":"1", "domain":"quest"}
            ],
            "records": [
                {"id":"c1", "source":"pack", "subject":"choice.7", "predicate":"requests",
                 "object":"action.advance", "scope":"quest"},
                {"id":"c2", "source":"pack", "subject":"action.advance",
                 "predicate":"uses_selector", "object":SELECTOR, "scope":"quest_vm.u32"},
                {"id":"c3", "source":"pack", "subject":"choice.10", "predicate":"requests",
                 "object":"action.read_entry", "scope":"quest"},
                {"id":"c4", "source":"pack", "subject":"action.read_entry",
                 "predicate":"content_only", "object":"record.entry.7", "scope":"quest"}
            ]
        });
        if self.catalog {
            let rows = doc["records"].as_array_mut().unwrap();
            for i in (0..8).filter(|&i| i != CHOSEN) {
                rows.push(json!({
                    "id": format!("k{i}"), "source": "pack", "subject": format!("action.{i}"),
                    "predicate": "uses_selector", "object": format!("0x{:X}", KEY + i),
                    "scope": "quest_vm.u32"
                }));
            }
        }
        doc
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn object(id: u32) -> Option<Argument> {
    Some(Argument {
        id,
        role: Role::Object,
        origin: Origin::Descriptor,
    })
}

fn arg(id: u32, role: Role) -> Option<Argument> {
    Some(Argument {
        id,
        role,
        origin: Origin::Descriptor,
    })
}

fn bind(registrar: u32, scope: &str) -> Binding {
    Binding {
        registrar: Rva(registrar),
        scope: scope.into(),
        domain: "quest".into(),
    }
}

fn quest() -> Binding {
    bind(QUEST_REGISTRAR, "quest_vm.u32")
}

fn journal() -> Binding {
    bind(UI_REGISTRAR, "journal_ui.u32")
}

fn signature(entry: u32, args: [Option<Argument>; 4], owners: &[(u32, &str)]) -> Signature {
    Signature {
        entry: Rva(entry),
        args,
        owners: owners.iter().map(|&(i, n)| (i, n.to_owned())).collect(),
    }
}

fn signatures() -> Vec<Signature> {
    vec![
        signature(
            quest_handler(CHOSEN),
            [object(1), arg(2, Role::Input), None, None],
            &[(1, "quest_instance")],
        ),
        signature(
            ui_handler(CHOSEN),
            [object(1), arg(3, Role::Output), None, None],
            &[(1, "quest_instance"), (3, "journal_view")],
        ),
    ]
}

fn derive(f: &Fixture, bindings: &[Binding], signatures: &[Signature]) -> Derived {
    trace::derive(&f.indexed(), &f.exe, bindings, signatures).unwrap()
}

/// Derived records as JSON, ready to filter.
fn records(d: &Derived) -> (Vec<Value>, Vec<Value>) {
    let (sources, records) = d.exchange("game.exe");
    (
        serde_json::from_value(serde_json::to_value(sources).unwrap()).unwrap(),
        serde_json::from_value(serde_json::to_value(records).unwrap()).unwrap(),
    )
}

/// The content exchange plus derived sources and records.
fn with(f: &Fixture, sources: &[Value], records: &[Value]) -> Value {
    let mut doc = f.content();
    doc["sources"]
        .as_array_mut()
        .unwrap()
        .extend(sources.iter().cloned());
    doc["records"]
        .as_array_mut()
        .unwrap()
        .extend(records.iter().cloned());
    doc
}

fn exchange(f: &Fixture, d: &Derived) -> Value {
    let (s, r) = records(d);
    with(f, &s, &r)
}

fn outcome(set: &Observations, key: &str) -> Value {
    serde_json::to_value(set.query(key)).unwrap()["outcome"].clone()
}

fn predicates(d: &Derived) -> BTreeSet<String> {
    records(d)
        .1
        .iter()
        .map(|r| r["predicate"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn content_only_exchange_cannot_reach_the_write() {
    let f = Fixture::new();
    let cold = f.run(&f.content(), false);
    assert_eq!(cold["index"]["decoded"], 1);
    assert_eq!(cold["index"]["observations"], 4);
    let baseline = f.candidates();
    assert_eq!(baseline["choice.7"], "missing_route");
    assert_eq!(baseline["choice.10"], "content_only");
    let counts = &read_json(&f.revision().join("candidates.json"))["counts"];
    assert_eq!(
        *counts,
        json!({
            "subjects": 2, "outcomes": {"content_only": 1, "missing_route": 1},
            "handlers": 0, "fields": 0, "conflicts": 0, "withheld_exports": 2,
            "omitted_examples": 0, "next_observation": "registration"
        })
    );
    let explained = f.explain("choice.7");
    assert_eq!(explained["outcome"], "missing_route");
    assert_eq!(explained["writers"], json!([]));
    assert_eq!(f.explain(FIELD)["outcome"], "unknown");

    // The index holds the evidence, but nothing in the command joins it.
    let sites = f.indexed().harvest.catalog.registration_sites.unwrap();
    let keyed: Vec<_> = sites
        .iter()
        .filter(|s| s.key == Some(EntryName::Hash(u64::from(KEY + CHOSEN))))
        .map(|s| (s.registrar.0, s.target.map(|t| t.0), s.width, s.uncertainty))
        .collect();
    assert_eq!(
        keyed,
        [
            (QUEST_REGISTRAR, Some(quest_handler(CHOSEN)), Some(32), None),
            (UI_REGISTRAR, Some(ui_handler(CHOSEN)), Some(32), None),
        ]
    );
}

#[test]
fn derived_route_and_write_complete_the_path_cold_and_warm() {
    let f = Fixture::new();
    f.run(&f.content(), false);
    let derived = derive(&f, &[quest(), journal()], &signatures());
    let sha = &f.build;
    assert_eq!(derived.module, *sha);
    assert_eq!(derived.version, trace::VERSION);
    // Sixteen routes, one per registration, with the sites that defined them.
    assert_eq!(derived.routes.len(), 16);
    let chosen: Vec<_> = derived
        .routes
        .iter()
        .filter(|r| r.selector == u64::from(KEY + CHOSEN))
        .map(|r| {
            (
                r.scope.as_str(),
                r.handler.0,
                r.site.0,
                r.key_source.unwrap().0,
                r.handler_source.unwrap().0,
            )
        })
        .collect();
    let at = |setup: u32| setup + 17 * CHOSEN;
    assert_eq!(
        chosen,
        [
            (
                "journal_ui.u32",
                ui_handler(CHOSEN),
                at(UI_SETUP) + 12,
                at(UI_SETUP),
                at(UI_SETUP) + 5
            ),
            (
                "quest_vm.u32",
                quest_handler(CHOSEN),
                at(QUEST_SETUP) + 12,
                at(QUEST_SETUP),
                at(QUEST_SETUP) + 5
            ),
        ]
    );
    // Only the helper store is a write. The call instruction is the hop.
    assert_eq!(
        derived.writes,
        [Write {
            handler: Rva(quest_handler(CHOSEN)),
            function: Rva(HELPER),
            via: Some(Rva(quest_handler(CHOSEN))),
            site: Rva(HELPER),
            field: FIELD.into(),
        }]
    );
    // Seven handlers in each registry have no signature.
    assert_eq!(derived.unresolved.len(), 14);
    assert!(derived
        .unresolved
        .iter()
        .all(|u| u.reason == Reason::NoSignature));

    let warm = f.run(&exchange(&f, &derived), true);
    assert_eq!(warm["resumed"], true);
    assert_eq!(warm["index"]["decoded"], 0);
    assert_eq!(warm["index"]["reused"], 1);
    let found = f.candidates();
    assert_eq!(found["choice.7"], "supported_path");
    let counts = &read_json(&f.revision().join("candidates.json"))["counts"];
    assert_eq!(
        counts["outcomes"],
        json!({"content_only": 1, "supported_path": 1})
    );
    assert_eq!(
        (&counts["handlers"], &counts["fields"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(counts["next_observation"], Value::Null);
    assert_eq!(found["choice.10"], "content_only");
    let forward = f.explain("choice.7");
    assert_eq!(forward["outcome"], "supported_path");
    assert_eq!(forward["exportable"], false);
    assert_eq!(
        forward["handlers"],
        json!([format!("{sha}+0x{:X}", quest_handler(CHOSEN))])
    );
    assert_eq!(forward["writers"], json!([format!("{sha}+0x{HELPER:X}")]));
    assert_eq!(forward["fields"], json!([FIELD]));
    assert_eq!(forward["evidence"].as_array().unwrap().len(), 5);
    let reverse = f.explain(FIELD);
    assert_eq!(reverse["choices"], json!(["choice.7"]));
    assert_eq!(reverse["outcome"], "supported_path");
    // The UI copy reads the field and writes an output, never the owner.
    assert_eq!(f.explain(VIEW)["outcome"], "unknown");

    // Same inputs again: same derivation, no decode, same revision and report.
    let manifest = fs::read(f.project().join("project.json")).unwrap();
    let report = fs::read(f.revision().join("candidates.json")).unwrap();
    let mut reordered = signatures();
    reordered.reverse();
    let again = derive(&f, &[journal(), quest()], &reordered);
    assert_eq!(again, derived);
    let repeat = f.run(&exchange(&f, &again), true);
    assert_eq!(repeat["index"]["decoded"], 0);
    assert_eq!(
        manifest,
        fs::read(f.project().join("project.json")).unwrap()
    );
    assert_eq!(
        report,
        fs::read(f.revision().join("candidates.json")).unwrap()
    );
    // A different claim is a different input, even with the same module.
    assert_ne!(derive(&f, &[quest()], &signatures()).input, derived.input);
}

#[test]
fn each_missing_or_competing_link_is_reported_not_guessed() {
    let f = Fixture::new();
    f.run(&f.content(), false);
    let full = derive(&f, &[quest(), journal()], &signatures());
    let (sources, rows) = records(&full);
    let set = f.parse(&with(&f, &sources, &rows));
    assert_eq!(outcome(&set, "choice.7"), "supported_path");

    // Record order does not change the canonical exchange or the answer.
    let mut reversed = rows.clone();
    reversed.reverse();
    let other = f.parse(&with(&f, &sources, &reversed));
    assert_eq!(
        serde_json::to_value(&other).unwrap(),
        serde_json::to_value(&set).unwrap()
    );
    assert_eq!(
        serde_json::to_value(other.query("choice.7")).unwrap(),
        serde_json::to_value(set.query("choice.7")).unwrap()
    );

    let without = |predicate: &str| {
        let kept: Vec<_> = rows
            .iter()
            .filter(|r| r["predicate"] != predicate)
            .cloned()
            .collect();
        f.parse(&with(&f, &sources, &kept))
    };
    assert_eq!(outcome(&without("routes_to"), "choice.7"), "missing_route");
    assert_eq!(outcome(&without("writes"), "choice.7"), "handler_only");

    // No registry binding: the sites are indexed but no route is derived.
    let unbound = derive(&f, &[], &signatures());
    assert!(unbound.routes.is_empty() && unbound.writes.is_empty());
    let set = f.parse(&exchange(&f, &unbound));
    assert_eq!(outcome(&set, "choice.7"), "missing_route");

    // Only the unrelated registry bound: its handler never joins the choice.
    let ui_only = derive(&f, &[journal()], &signatures());
    assert!(ui_only.writes.is_empty());
    let set = f.parse(&exchange(&f, &ui_only));
    assert_eq!(outcome(&set, "choice.7"), "missing_route");

    // Binding by selector value alone puts both handlers in one scope.
    let conflated = derive(
        &f,
        &[quest(), bind(UI_REGISTRAR, "quest_vm.u32")],
        &signatures(),
    );
    let set = f.parse(&exchange(&f, &conflated));
    let ambiguous = serde_json::to_value(set.query("choice.7")).unwrap();
    assert_eq!(ambiguous["outcome"], "ambiguous");
    assert_eq!(ambiguous["handlers"].as_array().unwrap().len(), 2);

    // A width that disagrees with the operand drops every route, with reasons.
    let narrow = derive(&f, &[bind(QUEST_REGISTRAR, "quest_vm.u16")], &signatures());
    assert!(narrow.routes.is_empty());
    assert_eq!(narrow.unresolved.len(), 8);
    assert!(narrow
        .unresolved
        .iter()
        .all(|u| u.reason == Reason::WidthMismatch));

    // No signature, or no argument with the object role: no write is assumed.
    let unsigned = derive(&f, &[quest()], &[]);
    assert!(unsigned.unresolved.contains(&Unresolved {
        at: Rva(quest_handler(CHOSEN)),
        reason: Reason::NoSignature,
    }));
    let set = f.parse(&exchange(&f, &unsigned));
    assert_eq!(outcome(&set, "choice.7"), "handler_only");
    let input_only = [signature(
        quest_handler(CHOSEN),
        [arg(1, Role::Input), arg(2, Role::Input), None, None],
        &[],
    )];
    let derived = derive(&f, &[quest()], &input_only);
    assert_eq!(predicates(&derived), BTreeSet::from(["routes_to".into()]));
    let set = f.parse(&exchange(&f, &derived));
    assert_eq!(outcome(&set, "choice.7"), "handler_only");
    assert_eq!(outcome(&set, "choice.10"), "content_only");

    // An object without an owner name is left open rather than invented.
    let nameless = [signature(
        quest_handler(CHOSEN),
        [object(1), arg(2, Role::Input), None, None],
        &[],
    )];
    let derived = derive(&f, &[quest()], &nameless);
    assert!(derived.writes.is_empty());
    assert!(derived.unresolved.contains(&Unresolved {
        at: Rva(quest_handler(CHOSEN)),
        reason: Reason::UnnamedOwner,
    }));

    // Wrong bytes, duplicate claims and malformed scopes are refused.
    let module = f.indexed();
    let mut other = f.exe.clone();
    other.push(0);
    assert!(trace::derive(&module, &other, &[quest()], &[]).is_err());
    assert!(trace::derive(&module, &f.exe, &[quest(), quest()], &[]).is_err());
    assert!(trace::derive(&module, &f.exe, &[bind(QUEST_REGISTRAR, "quest_vm")], &[]).is_err());
    let twice = [signatures().remove(0), signatures().remove(0)];
    assert!(trace::derive(&module, &f.exe, &[quest()], &twice).is_err());
}

fn inferred(f: &Fixture) -> Vec<Inference> {
    let claims = trace::claims(&f.parse(&f.content()));
    trace::infer_bindings(&f.indexed(), &claims).unwrap()
}

#[test]
fn registry_binding_is_inferred_only_when_one_registrar_fits() {
    // Eight declared selectors that match the quest registrar only.
    let f = Fixture::with(distinct, true);
    f.run(&f.content(), false);
    let result = inferred(&f);
    assert_eq!(result.len(), 1);
    let quest_vm = &result[0];
    assert_eq!(quest_vm.selectors, 8);
    assert_eq!(quest_vm.decision, Decision::Bound);
    assert_eq!(quest_vm.binding, Some(quest()));
    let summary: Vec<_> = quest_vm
        .candidates
        .iter()
        .map(|c| (c.registrar.0, c.keys, c.training, c.held_out, c.supported))
        .collect();
    assert_eq!(
        summary,
        [
            (QUEST_REGISTRAR, 8, 6, 2, true),
            (UI_REGISTRAR, 8, 1, 0, false)
        ]
    );
    assert!(quest_vm.candidates[0].controls.iter().all(|&c| c == 0));

    // The inferred binding replaces the hand-written one end to end.
    let binding = quest_vm.binding.clone().unwrap();
    let derived = derive(&f, &[binding], &signatures());
    let warm = f.run(&exchange(&f, &derived), true);
    assert_eq!(warm["index"]["decoded"], 0);
    assert_eq!(f.candidates()["choice.7"], "supported_path");
    // `run` adds its own placeholder name for the same store. A supplied
    // owner name sits beside it and never replaces it.
    assert_eq!(f.explain("choice.7")["fields"], json!([FIELD, run_field()]));
    assert_eq!(inferred(&f), result);

    // Both registries carry all eight values: no registrar is preferred.
    let f = Fixture::with(shared, true);
    f.run(&f.content(), false);
    let result = inferred(&f);
    assert_eq!(result[0].decision, Decision::Ambiguous);
    assert_eq!(result[0].binding, None);
    assert!(result[0].candidates.iter().all(|c| c.supported));

    // One declared selector is too little evidence for any registrar.
    let f = Fixture::new();
    f.run(&f.content(), false);
    let result = inferred(&f);
    assert_eq!(result[0].decision, Decision::Unknown);
    assert_eq!(result[0].candidates.len(), 2);
    assert!(result[0].candidates.iter().all(|c| !c.supported));

    // A scope of another width, or with no width, matches nothing.
    let module = f.indexed();
    let claim = |scope: &str| Claim {
        scope: scope.into(),
        domain: "quest".into(),
        selectors: (0..8).map(|i| u64::from(KEY + i)).collect(),
    };
    let other = trace::infer_bindings(&module, &[claim("quest_vm.u16"), claim("quest_vm")]);
    let other = other.unwrap();
    assert_eq!(other.len(), 1);
    assert!(other[0].candidates.is_empty());
    assert_eq!(other[0].decision, Decision::Unknown);

    // Two scopes claiming the same registrar cannot both bind it.
    let mut twice = claim("quest_vm.u32");
    twice.domain = "journal".into();
    let both = trace::infer_bindings(&module, &[claim("quest_vm.u32"), twice]).unwrap();
    assert!(both
        .iter()
        .all(|i| i.decision == Decision::Ambiguous && i.binding.is_none()));
}

#[test]
fn object_role_is_inferred_from_registry_wide_use() {
    let f = Fixture::with(distinct, true);
    f.run(&f.content(), false);
    let module = f.indexed();
    let quest_roles = trace::infer_roles(&module, &f.exe, Rva(QUEST_REGISTRAR)).unwrap();
    assert_eq!(quest_roles.handlers.len(), 8);
    assert!(quest_roles.skipped.is_empty());
    assert_eq!(quest_roles.positions[0].dereferenced, 8);
    assert_eq!(quest_roles.positions[0].written, 1);
    assert_eq!(quest_roles.positions[1].dereferenced, 0);
    assert_eq!(quest_roles.decision, Decision::Bound);
    assert_eq!(quest_roles.object, Some(0));

    // Every UI handler touches both arguments: object or output is unknowable.
    let ui_roles = trace::infer_roles(&module, &f.exe, Rva(UI_REGISTRAR)).unwrap();
    assert_eq!(ui_roles.positions[0].dereferenced, 8);
    assert_eq!(ui_roles.positions[1].dereferenced, 8);
    assert_eq!(ui_roles.decision, Decision::Ambiguous);
    assert!(ui_roles.signatures("journal_ui.arg").is_empty());

    // No hand-written input: binding and roles both come from evidence.
    let binding = inferred(&f)[0].binding.clone().unwrap();
    let owner = "quest_vm.arg0";
    let signatures = quest_roles.signatures(owner);
    assert_eq!(signatures.len(), 8);
    assert!(signatures.iter().all(|s| s.args[0]
        .is_some_and(|a| a.role == Role::Object && a.origin == Origin::Consensus)
        && s.args[1..].iter().all(Option::is_none)));
    let derived = derive(&f, &[binding], &signatures);
    let fields: BTreeSet<_> = derived.writes.iter().map(|w| w.field.as_str()).collect();
    assert_eq!(fields, BTreeSet::from(["quest_vm.arg0+0x28:u16"]));
    f.run(&exchange(&f, &derived), true);
    assert_eq!(f.candidates()["choice.7"], "supported_path");
    let reverse = f.explain("quest_vm.arg0+0x28:u16");
    assert_eq!(reverse["choices"], json!(["choice.7"]));
    assert_eq!(
        f.explain("choice.7")["writers"],
        json!([format!("{}+0x{HELPER:X}", f.build)])
    );

    // An address that registers nothing gives no handlers and no roles.
    let roles = trace::infer_roles(&module, &f.exe, Rva(TEXT + 0x10)).unwrap();
    assert!(roles.handlers.is_empty());
    assert_eq!(roles.decision, Decision::Unknown);
    let mut other = f.exe.clone();
    other.push(0);
    assert!(trace::infer_roles(&module, &other, Rva(QUEST_REGISTRAR)).is_err());
}

#[test]
fn a_write_only_position_stays_a_candidate() {
    let f = Fixture::from_module(module_with(distinct, true), true);
    f.run(&f.content(), false);
    let module = f.indexed();
    let roles = trace::infer_roles(&module, &f.exe, Rva(QUEST_REGISTRAR)).unwrap();
    assert_eq!(roles.positions[1].dereferenced, 7);
    assert_eq!(roles.positions[1].written, 7);
    assert_eq!(roles.positions[1].read, 0);
    assert_eq!(roles.decision, Decision::Unknown);
    assert_eq!((roles.object, roles.write_only), (None, Some(1)));
    assert!(roles.signatures("quest_vm.arg").is_empty());
    // The run binds no role, so the choice does not reach a state write.
    let candidates = read_json(&f.revision().join("candidates.json"));
    assert_eq!(candidates["trace"]["roles_bound"], 0);
    assert_ne!(f.candidates()["choice.7"], "supported_path");
}

#[test]
fn run_derives_the_path_from_content_facts_alone() {
    // Content facts only. `run` infers the registry and the object argument.
    let f = Fixture::with(distinct, true);
    let cold = f.run(&f.content(), false);
    assert_eq!(cold["index"]["decoded"], 1);
    assert_eq!(cold["index"]["observations"], 11);
    let found = f.candidates();
    assert_eq!(found["choice.7"], "supported_path");
    assert_eq!(found["choice.10"], "content_only");
    let candidates = read_json(&f.revision().join("candidates.json"));
    assert_eq!(
        candidates["trace"],
        json!({
            "claims": 1, "bound": 1, "ambiguous": 0, "unknown": 0, "roles_bound": 1,
            "routes": 8, "writes": 1, "unresolved": 0
        })
    );
    let owner_field = run_field();
    let owner_field = owner_field.as_str();
    let forward = f.explain("choice.7");
    assert_eq!(forward["fields"], json!([owner_field]));
    assert_eq!(forward["exportable"], false);
    assert_eq!(f.explain(owner_field)["choices"], json!(["choice.7"]));
    // The supplied exchange is stored unchanged. Derived links live apart.
    let stored = read_json(&f.revision().join("observations.json"));
    assert!(stored["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["predicate"] != "routes_to" && r["predicate"] != "writes"));
    let trace_doc = read_json(&f.revision().join("trace.json"));
    assert_eq!(trace_doc["version"], trace::VERSION);
    assert_eq!(trace_doc["module"], f.build);
    let ledger = read_json(&f.project().join("ledger.json"));
    let jobs = ledger["jobs"].as_object().unwrap();
    assert_eq!(jobs.keys().filter(|k| k.starts_with("trace:")).count(), 1);

    // Unchanged inputs: no decode, same revision and bytes.
    let manifest = fs::read(f.project().join("project.json")).unwrap();
    let report = fs::read(f.revision().join("candidates.json")).unwrap();
    let warm = f.run(&f.content(), true);
    assert_eq!(warm["index"]["decoded"], 0);
    assert_eq!(
        manifest,
        fs::read(f.project().join("project.json")).unwrap()
    );
    assert_eq!(
        report,
        fs::read(f.revision().join("candidates.json")).unwrap()
    );

    // A tampered trace is refused rather than trusted.
    let path = f.revision().join("trace.json");
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b' ');
    fs::write(&path, bytes).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(f.tmp.path())
        .args([
            "explain",
            "--project",
            "project",
            "--query",
            "choice.7",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("trace digest mismatch"));

    // Shared keys: the evidence cannot pick a registry, so nothing is derived.
    let f = Fixture::with(shared, true);
    f.run(&f.content(), false);
    assert_eq!(f.candidates()["choice.7"], "missing_route");
    let candidates = read_json(&f.revision().join("candidates.json"));
    assert_eq!(candidates["trace"]["ambiguous"], 1);
    assert_eq!(candidates["trace"]["routes"], 0);
}

#[test]
fn evidence_packets_are_bounded_paged_and_revision_bound() {
    let f = Fixture::with(distinct, true);
    f.run(&f.content(), false);
    let sha = f.build.clone();
    let tool = |args: &[&str], code: i32| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .current_dir(f.tmp.path())
            .args(args)
            .args(["--project", "project", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };

    // The key reaches the exact handler and the write, with sources.
    let first = tool(&["evidence", "--query", "choice.7", "--limit", "2"], 0);
    assert_eq!(first["schema"], "sledgehammer.evidence/1");
    assert_eq!(first["status"], "ok");
    assert_eq!(first["data"]["outcome"], "supported_path");
    assert_eq!(
        first["data"]["handlers"],
        json!([format!("{sha}+0x{:X}", quest_handler(CHOSEN))])
    );
    assert_eq!(first["data"]["fields"], json!([run_field()]));
    assert_eq!(first["total"], 5);
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    // Walk every page: no overlap, no gap, same order as one large page.
    let mut ids = Vec::new();
    let mut page = first;
    loop {
        ids.extend(
            page["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["id"].clone()),
        );
        let Some(next) = page["next"].as_str().map(str::to_owned) else {
            break;
        };
        page = tool(
            &[
                "evidence", "--query", "choice.7", "--limit", "2", "--cursor", &next,
            ],
            0,
        );
    }
    let all = tool(&["evidence", "--query", "choice.7", "--limit", "40"], 0);
    let whole: Vec<_> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert_eq!(ids, whole);
    assert_eq!(ids.len(), 5);
    let derived = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["origin"] == "derived")
        .count();
    assert_eq!(derived, 3);
    let stale = format!("{}:2", "0".repeat(64));
    let refused = tool(&["evidence", "--query", "choice.7", "--cursor", &stale], 1);
    assert_eq!(refused["error"], "stale_cursor");
    assert_eq!(
        tool(&["evidence", "--query", "choice.70"], 0)["status"],
        "unknown"
    );

    // The inferred owner lists its one field and the helper that writes it.
    let owner = tool(&["inspect-struct", "--owner", &run_owner()], 0);
    assert_eq!(owner["data"]["owner_basis"], "inferred_registry_argument");
    assert_eq!(owner["items"][0]["field"], run_field());
    assert_eq!(
        owner["items"][0]["writers"],
        json!([format!("{sha}+0x{HELPER:X}")])
    );
    assert_eq!(owner["items"][0]["origin"], json!(["derived"]));
    assert_eq!(
        tool(&["inspect-struct", "--owner", "nobody"], 0)["status"],
        "unknown"
    );
    assert_eq!(
        tool(&["inspect-struct", "--owner", "a+b"], 1)["error"],
        "bad_subject"
    );

    // Function evidence is build-scoped: a bare RVA is refused.
    let handler = format!("{sha}+0x{:X}", quest_handler(CHOSEN));
    let context = tool(&["function-evidence", "--function", &handler], 0);
    assert_eq!(context["data"]["routes"], 1);
    assert_eq!(context["data"]["callees"], 1);
    let bare = format!("0x{:X}", quest_handler(CHOSEN));
    assert_eq!(
        tool(&["function-evidence", "--function", &bare], 1)["error"],
        "bad_subject"
    );

    // One register reused at two sites gives two different answers.
    let function = format!("{sha}+0x{REUSE:X}");
    let slice = |site: u32, direction: &str| {
        let site = format!("0x{site:X}");
        tool(
            &[
                "slice",
                "--exe",
                "install/game.exe",
                "--function",
                &function,
                "--site",
                &site,
                "--direction",
                direction,
            ],
            0,
        )
    };
    let read = slice(REUSE + 3, "definitions");
    let write = slice(REUSE + 9, "definitions");
    assert_eq!(read["status"], "ok");
    assert_eq!(read["items"][0]["kind"], "read");
    assert_eq!(write["items"][0]["kind"], "write");
    assert_ne!(read["items"][0]["field"], write["items"][0]["field"]);
    assert_eq!(read["items"][0]["field"]["owner"], 1);
    assert_eq!(write["items"][0]["field"]["owner"], 3);
    // Both bases originate at the entry, where the arguments are defined.
    assert_eq!(
        read["items"][0]["definitions"],
        json!([format!("0x{REUSE:X}")])
    );
    assert_eq!(slice(REUSE, "uses")["total"], 2);
    assert_eq!(slice(REUSE + 1, "definitions")["status"], "unknown");
}

fn kinds(a: &audit::Audit) -> Vec<String> {
    a.issues
        .iter()
        .map(|i| {
            serde_json::to_value(i.kind)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

#[test]
fn audit_checks_proposals_without_a_model() {
    let f = Fixture::with(distinct, true);
    f.run(&f.content(), false);
    let sha = f.build.clone();
    let helper = format!("{sha}+0x{HELPER:X}");
    let set = Project::open(&f.project())
        .unwrap()
        .observations(&f.project())
        .unwrap();
    let write = set
        .records()
        .iter()
        .find(|r| r.predicate == "writes" && r.subject == helper)
        .unwrap()
        .id
        .clone();
    let route = set
        .records()
        .iter()
        .find(|r| r.predicate == "routes_to")
        .unwrap()
        .id
        .clone();
    let base = || audit::Proposal {
        subject: helper.clone(),
        status: audit::Claim::InferredRole,
        label: Some("SetQuestStep".into()),
        tags: vec!["quest".into()],
        support: vec![write.clone()],
        against: vec![],
        alternative: Some("copies a journal value".into()),
        next_check: Some("compare a choice that does not advance".into()),
        signature: Some("fn(ptr, u16)".into()),
        fields: vec![run_field()],
    };
    let check = |p: &audit::Proposal| audit::audit(&f.project(), Some(&f.exe), p).unwrap();

    // A proposal that matches the facts and the argument registers.
    let good = check(&base());
    assert_eq!(
        good.outcome,
        audit::Outcome::ConsistentWithPacket,
        "{good:?}"
    );
    assert!(good.issues.is_empty());
    assert_eq!(good.build, sha);

    // A fake citation, copied evidence and a labelled unknown are proven.
    let mut fake = base();
    fake.support.push("o99".into());
    let a = check(&fake);
    assert_eq!(a.outcome, audit::Outcome::Contradicted);
    assert_eq!(a.issues[0].facts, vec!["o99".to_owned()]);
    let mut copied = base();
    copied.against = vec![write.clone()];
    assert!(kinds(&check(&copied)).contains(&"copied_evidence".into()));
    let mut labelled = base();
    labelled.status = audit::Claim::Unknown;
    assert!(kinds(&check(&labelled)).contains(&"label_on_unknown".into()));
    // An honest unknown stays under review.
    let mut unknown = base();
    unknown.status = audit::Claim::Unknown;
    unknown.label = None;
    let a = check(&unknown);
    assert_eq!(a.outcome, audit::Outcome::NeedsEvidence);
    assert_eq!(kinds(&a), vec!["no_role"]);
    // A citation that never mentions the subject is weak, not false.
    let mut unrelated = base();
    unrelated.support = vec![route.clone()];
    let a = check(&unrelated);
    assert_eq!(a.outcome, audit::Outcome::NeedsEvidence);
    assert_eq!(kinds(&a), vec!["unrelated_evidence"]);

    // Field claims: another width, an unlinked owner, an unobserved offset.
    let mut fields = base();
    fields.fields = vec![
        format!("{}+0x28:u32", run_owner()),
        "Player+0x28:u16".into(),
        format!("{}+0x80:u8", run_owner()),
    ];
    let a = check(&fields);
    assert_eq!(a.outcome, audit::Outcome::NeedsEvidence);
    assert_eq!(
        kinds(&a),
        vec!["incompatible_field", "owner_unlinked", "unobserved_field"]
    );

    // A float where the function dereferences the integer register is an ABI
    // contradiction, and two agreeing critics cannot override it.
    let mut abi = base();
    abi.signature = Some("fn(f32, u16)".into());
    let a = check(&abi);
    assert_eq!(a.outcome, audit::Outcome::Contradicted);
    assert_eq!(kinds(&a), vec!["abi_mismatch"]);
    assert_eq!(a.issues[0].facts, vec![format!("site@0x{HELPER:X}")]);
    let agree = || audit::Critique {
        subject: helper.clone(),
        outcome: audit::Outcome::ConsistentWithPacket,
        facts: vec![write.clone()],
        reason: "the write supports it".into(),
        next_observation: None,
    };
    let r = audit::review(&f.project(), a.clone(), vec![agree(), agree()]).unwrap();
    assert_eq!(r.outcome, audit::Outcome::Contradicted);
    assert_eq!(r.accepted.len(), 2);
    // A critic citing an invented fact is rejected and keeps review open.
    let mut invented = agree();
    invented.facts = vec!["o404".into()];
    let r = audit::review(&f.project(), good.clone(), vec![invented]).unwrap();
    assert_eq!(r.outcome, audit::Outcome::NeedsEvidence);
    assert_eq!(r.rejected[0].0, 0);
    assert!(r.accepted.is_empty());

    // Windows x64 assigns registers by position: a float read from XMM1 is the
    // second argument, so it cannot establish fn(ptr, ptr, f32).
    let mut float = base();
    float.subject = format!("{sha}+0x{FLOAT:X}");
    float.fields = vec![];
    float.signature = Some("fn(ptr, ptr, f32)".into());
    let a = check(&float);
    assert!(!a.issues.iter().any(|i| i.proven), "{a:?}");
    let k = kinds(&a);
    assert!(k.contains(&"unobserved_float".into()), "{k:?}");
    assert!(k.contains(&"undeclared_input".into()), "{k:?}");
    float.signature = Some("fn(ptr, f32)".into());
    let k = kinds(&check(&float));
    assert!(!k.contains(&"unobserved_float".into()), "{k:?}");
    assert!(!k.contains(&"undeclared_input".into()), "{k:?}");

    // Another module's subject is stale; without bytes the signature is skipped.
    let mut stale = base();
    stale.subject = format!("{}+0x{HELPER:X}", "0".repeat(64));
    assert_eq!(kinds(&check(&stale)), vec!["stale_module"]);
    let a = audit::audit(&f.project(), None, &base()).unwrap();
    assert!(a.limitations.iter().any(|l| l.contains("no module bytes")));

    // The CLI gives the same audit.
    let proposal = f.tmp.path().join("proposal.json");
    fs::write(&proposal, serde_json::to_vec(&abi).unwrap()).unwrap();
    let cli = f.cli(&[
        "audit",
        "--project",
        "project",
        "--proposal",
        "proposal.json",
        "--exe",
        "install/game.exe",
    ]);
    assert_eq!(cli["outcome"], "contradicted");
    assert_eq!(cli["issues"][0]["kind"], "abi_mismatch");
}

#[test]
fn a_trace_failure_keeps_the_disk_pass() {
    let f = Fixture::with(distinct, true);
    // A registry name near the field limit fits in the supplied exchange,
    // but the derived owner built from it does not, so combining fails. The
    // run still publishes the disk pass, without trace.json.
    let long = "q".repeat(4080);
    let text = f
        .content()
        .to_string()
        .replace("quest_vm.u32", &format!("{long}.u32"));
    fs::write(f.tmp.path().join("exchange.json"), text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(f.tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "project",
            "--observations",
            "exchange.json",
            "--json",
        ])
        .output()
        .unwrap();
    // Exit 2: published, but partial.
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["partial"], true, "{summary}");
    assert!(summary["trace_skipped"].is_string(), "{summary}");
    assert!(!f.revision().join("trace.json").exists());
    let candidates = read_json(&f.revision().join("candidates.json"));
    assert!(candidates["trace"]["skipped"].is_string());
    assert_eq!(f.candidates()["choice.7"], "missing_route");
    let ledger = read_json(&f.project().join("ledger.json"));
    assert!(ledger.to_string().contains("failed"), "{ledger}");
}

#[test]
fn a_shared_helper_writes_for_each_caller_separately() {
    let f = Fixture::new();
    f.run(&f.content(), false);
    let mut d = derive(&f, &[quest()], &signatures());
    let w = d.writes.iter().find(|w| w.via.is_some()).unwrap().clone();
    let route = d
        .routes
        .iter()
        .find(|r| r.handler == w.handler)
        .unwrap()
        .clone();
    // A second handler calls the same helper on another object.
    let other = Rva(quest_handler(0));
    d.routes.push(Route {
        handler: other,
        site: Rva(route.site.0 + 0x40),
        selector: route.selector + 1,
        ..route
    });
    d.writes.push(Write {
        handler: other,
        field: "other_object+0x28:u16".into(),
        ..w.clone()
    });
    let (_, records) = d.exchange("game.exe");
    let address = |rva: Rva| format!("{}+0x{:X}", f.build, rva.0);
    let writer = |field: &str| -> Vec<String> {
        records
            .iter()
            .filter(|r| r.predicate == "writes" && r.object == field)
            .map(|r| r.subject.clone())
            .collect()
    };
    assert_eq!(writer(&w.field), vec![address(w.handler)]);
    assert_eq!(writer("other_object+0x28:u16"), vec![address(other)]);
    assert!(!records
        .iter()
        .any(|r| r.predicate == "writes" && r.subject == address(w.function)));
}

#[test]
fn contract_checks_bind_to_the_active_revision_and_do_not_trust_matching_labels() {
    let f = Fixture::with(distinct, true);
    f.run(&f.content(), false);
    let project = Project::open(&f.project()).unwrap();
    let subject = format!("{}+0x{HELPER:X}", f.build);
    let facts = project.observations(&f.project()).unwrap();
    let write = facts
        .records()
        .iter()
        .find(|r| r.predicate == "writes" && r.subject == subject)
        .unwrap();
    let proposal = json!({"subject":subject,"status":"inferred_role","label":"SetQuestStep","support":[write.id],"signature":"fn(ptr, u16)"});
    let contract = json!({"receiver":{"instance":"Quest"},"parameters":["ptr","u16"],"return_transport":{"direct":"void"},"lifetime":"call","thread":"main","phase":"update","error_path":"infallible","state_effect":"write"});
    let mut pair = json!({"subject":subject,"revision":project.revision,"contract_revision":1,"reviewed":contract,"proposed":contract});
    fs::write(f.tmp.path().join("proposal.json"), proposal.to_string()).unwrap();
    let check = |pair: &serde_json::Value| {
        fs::write(f.tmp.path().join("pair.json"), pair.to_string()).unwrap();
        f.cli(&[
            "audit",
            "--project",
            "project",
            "--proposal",
            "proposal.json",
            "--exe",
            "install/game.exe",
            "--contracts",
            "pair.json",
        ])
    };
    assert_eq!(check(&pair)["outcome"], "consistent_with_packet");
    pair["proposed"]["lifetime"] = json!(null);
    assert_eq!(check(&pair)["outcome"], "needs_evidence");
    pair["proposed"]["state_effect"] = json!("read_only");
    let report = check(&pair);
    assert_eq!(report["outcome"], "contradicted");
    assert_eq!(report["issues"][0]["kind"], "contract_mismatch");
    pair["revision"] = json!("old");
    assert!(audit::audit_with_contracts(
        &f.project(),
        Some(&f.exe),
        &serde_json::from_value(proposal).unwrap(),
        Some(&serde_json::from_value(pair).unwrap())
    )
    .is_err());
}

#[test]
fn reviewed_function_and_field_require_the_same_owner_and_verified_effect() {
    use sledgehammer_discover::export::export_review;
    let f = Fixture::with(distinct, true);
    f.run(&f.content(), false);
    let project = Project::open(&f.project()).unwrap();
    let facts = project.observations(&f.project()).unwrap();
    let subject = format!("{}+0x{HELPER:X}", f.build);
    let write = facts
        .records()
        .iter()
        .find(|r| r.subject == subject && r.predicate == "writes")
        .unwrap();
    let contract = json!({"receiver":{"instance":run_owner()},"parameters":["ptr","u16"],"return_transport":{"direct":"void"},"lifetime":"call","thread":"main","phase":"update","error_path":"infallible","state_effect":"write"});
    let mut input = json!({"schema":1,"build":f.build,"revision":project.revision,"entries":[
        {"id":"quest.advance","kind":"function","expected":HELPER,
        "signatures":[{"kind":"pattern","pattern":"66 89 51 28 C3"}],
        "proposal":{"subject":subject,"status":"inferred_role","label":"advance","support":[write.id],"signature":"fn(ptr, u16)","fields":[run_field()]},"proposed":contract},
        {"id":"quest.step","kind":"field_offset","expected":40,"owner":run_owner(),"scalar":"u16",
        "signatures":[{"kind":"field_disp","pattern":"66 89 51 ?? C3","disp_at":3,"size":1}]}
    ]});
    let check = |selection: &Value, reference: &Value| {
        let bytes = serde_json::to_vec(selection).unwrap();
        let decision = |id: &str, reviewed: &Value| json!({"id":id,"reviewer":"lab","decision":"approve","contract_revision":1,"basis":"independent_fixture","rationale":"checked against the generated answer key","alternatives":"excluded the UI copy","reviewed":reviewed});
        let reviews = json!({"schema":1,"selection_sha256":file_sha256(&bytes),"decisions":[decision("quest.advance",reference),decision("quest.step",&Value::Null)]});
        export_review(
            &f.project(),
            &f.exe,
            &bytes,
            &serde_json::to_vec(&reviews).unwrap(),
            None,
        )
        .unwrap()
    };
    let good = check(&input, &contract);
    assert_eq!(good["rejected"], json!([]), "{good}");
    assert_eq!(good["candidates"].as_array().unwrap().len(), 2);
    let mut wrong = contract.clone();
    wrong["return_transport"] = json!({"direct":"f32"});
    assert_eq!(check(&input, &wrong)["rejected"][0]["id"], "quest.advance");
    wrong = contract.clone();
    wrong["receiver"] = json!({"instance":"Journal"});
    input["entries"][0]["proposed"] = wrong.clone();
    input["entries"][1]["owner"] = json!("Journal");
    assert_eq!(check(&input, &wrong)["candidates"], json!([]));
}
