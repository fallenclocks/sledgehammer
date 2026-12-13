//! One generated choice traced from content to a field write, offline.
//!
//! The exchange given to `run` holds only content facts. The registration,
//! call and write facts are derived here from the project's own indexed module
//! object and the existing `cfg` and `access` analyses. Two inputs have no
//! independent source in the index today and are passed explicitly: which
//! registrar serves which registry scope, and each handler's argument roles.
//! Everything is synthetic. Nothing here reads a real installation.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::{
    access::{self, Argument, Origin, Role, Storage},
    catalog::{EntryName, TransferKind},
    cfg::{self, Exit},
    flow::Kind,
    module_index::ModuleIndex,
    naming::file_sha256,
    observations::{Inventory, Observations, VerifiedSource},
};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{PeImage, Rva};

const TEXT: u32 = section_rva(0);
const QUEST_SETUP: u32 = TEXT + 0x100;
const UI_SETUP: u32 = TEXT + 0x200;
const QUEST_REGISTRAR: u32 = TEXT + 0x800;
const UI_REGISTRAR: u32 = TEXT + 0x810;
const HELPER: u32 = TEXT + 0xA00;
/// Opaque selector values, shared by both registries on purpose.
const KEY: u32 = 0xA55A_0000;
const CHOSEN: u32 = 3;
const SELECTOR: &str = "0xA55A0003";
const FIELD: &str = "quest_instance+0x28:u16";
const VIEW: &str = "journal_view+0x28:u16";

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
fn setup(start: u32, registrar: u32, handler: fn(u32) -> u32) -> Vec<u8> {
    let mut code = Vec::new();
    for i in 0..8 {
        code.push(0xB9); // mov ecx, key
        code.extend_from_slice(&(KEY + i).to_le_bytes());
        relative(&mut code, start, &[0x48, 0x8D, 0x15], handler(i)); // lea rdx, handler
        relative(&mut code, start, &[0xE8], registrar);
    }
    code.push(0xC3);
    code
}

/// A generated module with a quest registry and a journal UI registry. The
/// chosen quest handler calls a helper that stores a u16 into its object
/// argument. The UI handler for the same selector value copies that field
/// into an output view, which must never count as a state write.
fn module() -> Vec<u8> {
    let mut text = Blob::code(TEXT, 0x1000);
    let quest = setup(QUEST_SETUP, QUEST_REGISTRAR, quest_handler);
    let ui = setup(UI_SETUP, UI_REGISTRAR, ui_handler);
    text.put((QUEST_SETUP - TEXT) as usize, &quest);
    text.put((UI_SETUP - TEXT) as usize, &ui);
    text.put((QUEST_REGISTRAR - TEXT) as usize, &[0xC3]);
    text.put((UI_REGISTRAR - TEXT) as usize, &[0xC3]);
    for i in 0..8 {
        text.put((quest_handler(i) - TEXT) as usize, &[0xC3]);
        text.put((ui_handler(i) - TEXT) as usize, &[0xC3]);
    }
    let chosen = quest_handler(CHOSEN);
    let mut call = Vec::new();
    relative(&mut call, chosen, &[0xE8], HELPER); // call helper
    call.push(0xC3);
    text.put((chosen - TEXT) as usize, &call);
    // mov ax,[rcx+0x28]; mov [rdx+0x28],ax; ret
    let copy = [0x66, 0x8B, 0x41, 0x28, 0x66, 0x89, 0x42, 0x28, 0xC3];
    text.put((ui_handler(CHOSEN) - TEXT) as usize, &copy);
    // mov [rcx+0x28],dx; ret
    let store = [0x66, 0x89, 0x51, 0x28, 0xC3];
    text.put((HELPER - TEXT) as usize, &store);

    let mut pdata = Blob::data(section_rva(1), 0x100);
    let unwind = pdata.put(0xC0, &[1, 0, 0, 0]);
    let ranges = [
        (QUEST_SETUP, quest.len()),
        (UI_SETUP, ui.len()),
        (chosen, call.len()),
        (ui_handler(CHOSEN), copy.len()),
        (HELPER, store.len()),
    ];
    for (n, (begin, len)) in ranges.into_iter().enumerate() {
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

struct Fixture {
    tmp: tempfile::TempDir,
    exe: Vec<u8>,
    build: String,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("install");
        fs::create_dir(&root).unwrap();
        let exe = module();
        fs::write(root.join("game.exe"), &exe).unwrap();
        fs::write(root.join("choices.csv"), CONTENT).unwrap();
        let build = file_sha256(&exe);
        Self { tmp, exe, build }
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
                    sha256: file_sha256(CONTENT),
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
        json!({
            "schema": "sledgehammer.observations/1", "fixture": false, "build": self.build,
            "sources": [
                {"id":"pack", "kind":"content", "locator":"choices.csv",
                 "sha256":file_sha256(CONTENT), "reader":"sample", "version":"1", "domain":"quest"}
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
        })
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// Unverified input: this registrar serves this registry scope and domain.
struct Binding {
    registrar: u32,
    scope: &'static str,
}

/// Unverified input: argument roles and owner names for one function.
struct Signature {
    entry: u32,
    args: [Option<Argument>; 4],
    owners: &'static [(u32, &'static str)],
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

/// Why a derived fact exists, kept beside the exchange because its record IDs
/// become content hashes on import.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Provenance {
    Route {
        site: u32,
        key_source: u32,
        handler_source: u32,
    },
    Write {
        handler: u32,
        function: u32,
        via: Option<u32>,
        site: u32,
    },
}

#[derive(Debug)]
struct Derived {
    records: Vec<Value>,
    provenance: Vec<Provenance>,
    /// Handlers routed in a bound scope whose effects were not derived.
    unresolved: Vec<(u32, &'static str)>,
}

fn width_name(bytes: u32) -> Option<&'static str> {
    match bytes {
        1 => Some("u8"),
        2 => Some("u16"),
        4 => Some("u32"),
        8 => Some("u64"),
        _ => None,
    }
}

/// The proposed join. Registration sites come from the stored module object,
/// accesses from the bytes of that same module. A route needs a bound
/// registrar, a numeric key of the scope's width and a resolved target. A
/// write needs a complete analysis and an argument with the object role.
fn derive(f: &Fixture, bindings: &[Binding], signatures: &[Signature]) -> Derived {
    let module = f.indexed();
    assert_eq!(file_sha256(&f.exe), module.sha256);
    let image = PeImage::from_file_bytes(&f.exe).unwrap();
    let sha = &module.sha256;
    let mut out = Derived {
        records: Vec::new(),
        provenance: Vec::new(),
        unresolved: Vec::new(),
    };
    let mut routed = Vec::new();
    let sites = module.harvest.catalog.registration_sites.as_ref().unwrap();
    for s in sites {
        let Some(binding) = bindings.iter().find(|b| b.registrar == s.registrar.0) else {
            continue;
        };
        let (Some(EntryName::Hash(key)), Some(width), Some(target), None) =
            (&s.key, s.width, s.target, s.uncertainty)
        else {
            continue;
        };
        let bits = binding.scope.rsplit_once(".u").unwrap().1;
        if s.transfer == TransferKind::Indirect || bits != width.to_string() {
            continue;
        }
        out.records.push(json!({
            "id": format!("route@{:X}", s.site.0), "source": "registration",
            "subject": format!("0x{key:X}"), "predicate": "routes_to",
            "object": format!("{sha}+0x{:X}", target.0), "scope": binding.scope
        }));
        out.provenance.push(Provenance::Route {
            site: s.site.0,
            key_source: s.key_source.unwrap().0,
            handler_source: s.handler_source.unwrap().0,
        });
        routed.push(target.0);
    }
    routed.sort_unstable();
    routed.dedup();
    for handler in routed {
        let Some(signature) = signatures.iter().find(|s| s.entry == handler) else {
            out.unresolved.push((handler, "no signature"));
            continue;
        };
        let graph = cfg::from_image(&image, Rva(handler)).unwrap();
        // One explicit hop into direct callees that have their own range.
        let helpers: BTreeMap<_, _> = graph
            .blocks
            .values()
            .filter_map(|b| match b.exit {
                Exit::Call(Some(t)) => Some((t, cfg::from_image(&image, Rva(t)).ok()?)),
                _ => None,
            })
            .collect();
        let report = access::inspect(sha, &graph, signature.args, &helpers).unwrap();
        if !report.issues.is_empty() {
            out.unresolved.push((handler, "incomplete analysis"));
            continue;
        }
        for site in &report.sites {
            let (Some(argument), Some(field), Some(w)) = (
                site.argument,
                &site.access.field,
                width_name(site.access.width),
            ) else {
                continue;
            };
            if argument.role != Role::Object
                || site.storage != Storage::Inline
                || !matches!(site.access.kind, Kind::Write | Kind::ReadWrite)
            {
                continue;
            }
            let owner = signature
                .owners
                .iter()
                .find(|(id, _)| *id == field.owner)
                .unwrap()
                .1;
            if site.function != handler {
                out.records.push(json!({
                    "id": format!("call@{:X}", site.access.via.unwrap()), "source": "access",
                    "subject": format!("{sha}+0x{handler:X}"), "predicate": "calls",
                    "object": format!("{sha}+0x{:X}", site.function), "scope": sha
                }));
            }
            out.records.push(json!({
                "id": format!("write@{:X}", site.access.site), "source": "access",
                "subject": format!("{sha}+0x{:X}", site.function), "predicate": "writes",
                "object": format!("{owner}+0x{:X}:{w}", field.offset), "scope": sha
            }));
            out.provenance.push(Provenance::Write {
                handler,
                function: site.function,
                via: site.access.via,
                site: site.access.site,
            });
        }
    }
    out.provenance.sort_unstable();
    out
}

/// Add derived facts to the content exchange under their own named readers.
fn with(f: &Fixture, derived: &[Value]) -> Value {
    let mut doc = f.content();
    for (id, kind, reader) in [
        ("registration", "registration", "derived.registration_sites"),
        ("access", "access", "derived.access"),
    ] {
        doc["sources"].as_array_mut().unwrap().push(json!({
            "id": id, "kind": kind, "locator": "game.exe", "sha256": f.build,
            "reader": reader, "version": "1", "domain": "quest"
        }));
    }
    doc["records"]
        .as_array_mut()
        .unwrap()
        .extend(derived.iter().cloned());
    doc
}

fn quest() -> Binding {
    Binding {
        registrar: QUEST_REGISTRAR,
        scope: "quest_vm.u32",
    }
}

fn journal() -> Binding {
    Binding {
        registrar: UI_REGISTRAR,
        scope: "journal_ui.u32",
    }
}

fn signatures() -> [Signature; 2] {
    [
        Signature {
            entry: quest_handler(CHOSEN),
            args: [object(1), arg(2, Role::Input), None, None],
            owners: &[(1, "quest_instance")],
        },
        Signature {
            entry: ui_handler(CHOSEN),
            args: [object(1), arg(3, Role::Output), None, None],
            owners: &[(1, "quest_instance"), (3, "journal_view")],
        },
    ]
}

fn outcome(set: &Observations, key: &str) -> Value {
    serde_json::to_value(set.query(key)).unwrap()["outcome"].clone()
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
    let chosen = [
        Provenance::Route {
            site: QUEST_SETUP + 17 * CHOSEN + 12,
            key_source: QUEST_SETUP + 17 * CHOSEN,
            handler_source: QUEST_SETUP + 17 * CHOSEN + 5,
        },
        Provenance::Route {
            site: UI_SETUP + 17 * CHOSEN + 12,
            key_source: UI_SETUP + 17 * CHOSEN,
            handler_source: UI_SETUP + 17 * CHOSEN + 5,
        },
    ];
    assert!(chosen.iter().all(|p| derived.provenance.contains(p)));
    // Only the helper store is a write. The call instruction is the hop.
    let writes: Vec<_> = derived
        .provenance
        .iter()
        .filter(|p| matches!(p, Provenance::Write { .. }))
        .collect();
    assert_eq!(
        writes,
        [&Provenance::Write {
            handler: quest_handler(CHOSEN),
            function: HELPER,
            via: Some(quest_handler(CHOSEN)),
            site: HELPER,
        }]
    );
    // Sixteen routes, one per registration. Seven ret-only handlers in each
    // registry have no signature and stay unresolved instead of empty.
    let routes = derived
        .records
        .iter()
        .filter(|r| r["predicate"] == "routes_to")
        .count();
    assert_eq!(routes, 16);
    assert_eq!(derived.unresolved.len(), 14);

    let doc = with(&f, &derived.records);
    let warm = f.run(&doc, true);
    assert_eq!(warm["resumed"], true);
    assert_eq!(warm["index"]["decoded"], 0);
    assert_eq!(warm["index"]["reused"], 1);
    let found = f.candidates();
    assert_eq!(found["choice.7"], "supported_path");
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

    // Same inputs again: no decode, same revision and candidate bytes.
    let manifest = fs::read(f.project().join("project.json")).unwrap();
    let report = fs::read(f.revision().join("candidates.json")).unwrap();
    let again = derive(&f, &[quest(), journal()], &signatures());
    assert_eq!(again.records, derived.records);
    let repeat = f.run(&with(&f, &again.records), true);
    assert_eq!(repeat["index"]["decoded"], 0);
    assert_eq!(
        manifest,
        fs::read(f.project().join("project.json")).unwrap()
    );
    assert_eq!(
        report,
        fs::read(f.revision().join("candidates.json")).unwrap()
    );
}

#[test]
fn each_missing_or_competing_link_is_reported_not_guessed() {
    let f = Fixture::new();
    f.run(&f.content(), false);
    let full = derive(&f, &[quest(), journal()], &signatures());
    let set = f.parse(&with(&f, &full.records));
    assert_eq!(outcome(&set, "choice.7"), "supported_path");

    // Record order does not change the canonical exchange or the answer.
    let mut reversed = full.records.clone();
    reversed.reverse();
    let other = f.parse(&with(&f, &reversed));
    assert_eq!(
        serde_json::to_value(&other).unwrap(),
        serde_json::to_value(&set).unwrap()
    );
    assert_eq!(
        serde_json::to_value(other.query("choice.7")).unwrap(),
        serde_json::to_value(set.query("choice.7")).unwrap()
    );

    let without = |predicate: &str| {
        let kept: Vec<_> = full
            .records
            .iter()
            .filter(|r| r["predicate"] != predicate)
            .cloned()
            .collect();
        f.parse(&with(&f, &kept))
    };
    assert_eq!(outcome(&without("routes_to"), "choice.7"), "missing_route");
    assert_eq!(outcome(&without("writes"), "choice.7"), "handler_only");

    // No registry binding: the sites are indexed but no route is derived.
    let unbound = derive(&f, &[], &signatures());
    assert!(unbound.records.is_empty());
    let set = f.parse(&with(&f, &unbound.records));
    assert_eq!(outcome(&set, "choice.7"), "missing_route");

    // Only the unrelated registry bound: its handler never joins the choice.
    let ui_only = derive(&f, &[journal()], &signatures());
    assert!(ui_only
        .records
        .iter()
        .all(|r| r["predicate"] == "routes_to"));
    let set = f.parse(&with(&f, &ui_only.records));
    assert_eq!(outcome(&set, "choice.7"), "missing_route");

    // Binding by selector value alone puts both handlers in one scope.
    let conflated = derive(
        &f,
        &[
            quest(),
            Binding {
                registrar: UI_REGISTRAR,
                scope: "quest_vm.u32",
            },
        ],
        &signatures(),
    );
    let set = f.parse(&with(&f, &conflated.records));
    let ambiguous = serde_json::to_value(set.query("choice.7")).unwrap();
    assert_eq!(ambiguous["outcome"], "ambiguous");
    assert_eq!(ambiguous["handlers"].as_array().unwrap().len(), 2);

    // A width that disagrees with the operand drops the route.
    let narrow = derive(
        &f,
        &[Binding {
            registrar: QUEST_REGISTRAR,
            scope: "quest_vm.u16",
        }],
        &signatures(),
    );
    assert!(narrow.records.is_empty());

    // No signature, or no argument with the object role: no write is assumed.
    let set = f.parse(&with(&f, &derive(&f, &[quest()], &[]).records));
    assert_eq!(outcome(&set, "choice.7"), "handler_only");
    let input_only = [Signature {
        entry: quest_handler(CHOSEN),
        args: [arg(1, Role::Input), arg(2, Role::Input), None, None],
        owners: &[],
    }];
    let derived = derive(&f, &[quest()], &input_only);
    assert!(derived
        .records
        .iter()
        .all(|r| r["predicate"] == "routes_to"));
    let set = f.parse(&with(&f, &derived.records));
    assert_eq!(outcome(&set, "choice.7"), "handler_only");
    assert_eq!(outcome(&set, "choice.10"), "content_only");
}
