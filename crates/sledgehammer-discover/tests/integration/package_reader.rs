//! The address-package reader in `sledgehammer-scan`, rule by rule, on synthetic packages
//! written here with the `.shrt` writer. Each test changes one thing in a baseline that
//! opens, so the rule it names is the one that answers.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_discover::shrt_writer::{encode, ShrtRecord};
use sledgehammer_scan::package::{
    Dependency, Feature, Package, PublisherPolicy, Requirements, Status, SCHEMA, TARGET,
};
use sledgehammer_scan::shrt::layout;
use sledgehammer_scan::{BytePattern, HookPreference, TargetKind, MAX_FIELD_OFFSET};

const LIBRARY: &str = "demo.health";
const MANIFEST_REFUSED: &str = "wrong library, build, release, schema, target or payload digest";
const HEADER_REFUSED: &str = "table header or count mismatch";
/// A synthetic module digest: no executable was measured.
const BUILD_BYTES: [u8; 32] = [0x5a; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn build() -> String {
    hex(&BUILD_BYTES)
}

/// A well-formed digest that names nothing; distinct `n` give distinct digests.
fn digest(n: u8) -> String {
    hex(&[n; 32])
}

fn invalid(key: &str) -> String {
    format!("invalid or inconsistent symbol {key}")
}

fn refused(result: Result<Package, String>) -> String {
    match result {
        Ok(_) => panic!("accepted"),
        Err(e) => e,
    }
}

/// A manifest and the records of its table, edited by each test before writing.
struct Fixture {
    manifest: Value,
    records: Vec<ShrtRecord>,
    table_build: [u8; 32],
    table_version: u32,
}

fn symbol(id: u64, key: &str, kind: &str, domain: &str, status: &str) -> Value {
    json!({"key": key, "id": id, "kind": kind, "domain": domain, "contract_revision": 1,
        "status": status, "owner": null, "width": null,
        "record_sha256": null, "contract_sha256": null})
}

fn record_for(s: &Value, id: u64, value: u32) -> ShrtRecord {
    ShrtRecord {
        id,
        name: Some(s["key"].as_str().unwrap().to_owned()),
        kind: serde_json::from_value(s["kind"].clone()).unwrap(),
        value,
        quarantined: s["status"] != "available",
        icf_shared: false,
        hook: None,
        domain: Some(s["domain"].as_str().unwrap().to_owned()),
        prologue: None,
    }
}

/// Every shape in two domains: available function, vtable, data and field, a held
/// function that keeps its commitments, and a retired data symbol.
fn baseline() -> Fixture {
    let mut symbols = vec![
        symbol(10, "health.get", "function", "health", "available"),
        symbol(11, "health.table", "vtable", "health", "available"),
        symbol(20, "world.clock", "data", "world", "available"),
        symbol(21, "world.stats.hp", "field_offset", "world", "available"),
        symbol(30, "health.set", "function", "health", "held"),
        symbol(31, "world.legacy", "data", "world", "retired"),
    ];
    for (s, (record, contract)) in symbols.iter_mut().zip([
        (Some(1), Some(0x11)),
        (Some(2), Some(0x12)),
        (None, Some(0x13)),
        (None, Some(0x14)),
        (Some(5), Some(0x15)),
        (None, None),
    ]) {
        s["record_sha256"] = json!(record.map(digest));
        s["contract_sha256"] = json!(contract.map(digest));
    }
    symbols[1]["contract_revision"] = json!(2);
    symbols[3]["owner"] = json!("Stats");
    symbols[3]["width"] = json!(4);
    symbols[5]["contract_revision"] = json!(3);
    // Table slots are artifact-local: 1..=n in manifest order.
    let values = [0x1100, 0x8000, 0x9000, 0x20, 0, 0];
    let records = symbols
        .iter()
        .zip(values)
        .zip(1u64..)
        .map(|((s, value), slot)| record_for(s, slot, value))
        .collect();
    Fixture {
        manifest: json!({"schema": SCHEMA, "library": LIBRARY, "release": 1,
            "parent_sha256": null, "build": build(), "database_sha256": digest(0xdb),
            "target": TARGET, "payload_sha256": "", "symbols": symbols}),
        records,
        table_build: BUILD_BYTES,
        table_version: 1,
    }
}

impl Fixture {
    fn payload(&self) -> Vec<u8> {
        encode(&self.table_build, self.table_version, &self.records).unwrap()
    }
    /// Manifest bytes whose payload digest matches `payload`.
    fn sealed(&self, payload: &[u8]) -> Vec<u8> {
        let mut m = self.manifest.clone();
        m["payload_sha256"] = json!(sha256(payload));
        serde_json::to_vec_pretty(&m).unwrap()
    }
    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        let payload = self.payload();
        (self.sealed(&payload), payload)
    }
    fn open(&self) -> Result<Package, String> {
        let (manifest, payload) = self.files();
        Package::open(&manifest, &payload, LIBRARY, &build())
    }
    fn open_payload(&self, payload: &[u8]) -> Result<Package, String> {
        Package::open(&self.sealed(payload), payload, LIBRARY, &build())
    }
    fn symbol(&mut self, key: &str) -> &mut Value {
        self.manifest["symbols"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["key"] == key)
            .unwrap()
    }
    fn record(&mut self, key: &str) -> &mut ShrtRecord {
        self.records
            .iter_mut()
            .find(|r| r.name.as_deref() == Some(key))
            .unwrap()
    }
    /// Sets one field of the symbol `key`.
    fn set(&mut self, key: &str, field: &str, value: Value) {
        self.symbol(key)[field] = value;
    }
    /// Gives the symbol and its table entry a new key.
    fn rename(&mut self, key: &str, new: &str) {
        self.set(key, "key", json!(new));
        self.record(key).name = Some(new.to_owned());
    }
    /// Moves the symbol and its table entry to another domain.
    fn move_domain(&mut self, key: &str, domain: &str) {
        self.set(key, "domain", json!(domain));
        self.record(key).domain = Some(domain.to_owned());
    }
    fn hold(&mut self, key: &str) {
        self.set(key, "status", json!("held"));
        self.record(key).quarantined = true;
    }
    fn make_available(&mut self, key: &str, value: u32) {
        self.set(key, "status", json!("available"));
        let r = self.record(key);
        r.quarantined = false;
        r.value = value;
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Byte range of the section `tag` of a `.shrt` buffer.
fn section(payload: &[u8], tag: [u8; 4]) -> std::ops::Range<usize> {
    let count = u32_at(payload, 36) as usize;
    let dir = (0..count)
        .map(|i| layout::HEADER_LEN + i * layout::DIR_ENTRY_LEN)
        .find(|d| payload[*d..*d + 4] == tag)
        .unwrap();
    let word = |at: usize| u64::from_le_bytes(payload[at..at + 8].try_into().unwrap()) as usize;
    word(dir + 8)..word(dir + 8) + word(dir + 16)
}

/// Restores the checksum after an edit, as a deliberate writer would.
fn reseal(bytes: &mut [u8]) {
    let sum = layout::fnv64(bytes, 24..32);
    bytes[24..32].copy_from_slice(&sum.to_le_bytes());
}

// ---- 1. Baseline -------------------------------------------------------------------

#[test]
fn the_baseline_opens_and_exposes_its_manifest() {
    let f = baseline();
    let (manifest, payload) = f.files();
    let package = Package::open(&manifest, &payload, LIBRARY, &build()).unwrap();
    let m = package.manifest();
    assert_eq!(m.schema, SCHEMA);
    assert_eq!(m.target, TARGET);
    assert_eq!(m.library, LIBRARY);
    assert_eq!(m.release, 1);
    assert_eq!(m.parent_sha256, None);
    assert_eq!(m.build, build());
    assert_eq!(m.database_sha256, digest(0xdb));
    assert_eq!(m.payload_sha256, sha256(&payload));
    let ids: Vec<u64> = m.symbols.iter().map(|s| s.id).collect();
    assert_eq!(ids, [10, 11, 20, 21, 30, 31]);
    let field = &m.symbols[3];
    assert_eq!(field.kind, TargetKind::FieldOffset);
    assert_eq!(
        (field.owner.as_deref(), field.width),
        (Some("Stats"), Some(4))
    );
    assert_eq!(m.symbols[0].record_sha256, Some(digest(1)));
    assert_eq!(m.symbols[0].contract_sha256, Some(digest(0x11)));
    assert_eq!(m.symbols[1].contract_revision, 2);
    let statuses: Vec<Status> = m.symbols.iter().map(|s| s.status).collect();
    use Status::{Available, Held, Retired};
    assert_eq!(
        statuses,
        [Available, Available, Available, Available, Held, Retired]
    );
    assert_eq!(m.symbols[4].record_sha256, Some(digest(5)));
    assert_eq!(m.symbols[5].contract_sha256, None);
}

// ---- 2. open: the manifest ---------------------------------------------------------

fn manifest_refused(edit: impl FnOnce(&mut Fixture)) {
    let mut f = baseline();
    edit(&mut f);
    assert_eq!(refused(f.open()), MANIFEST_REFUSED);
}

#[test]
fn open_refuses_a_database_digest_that_is_not_a_digest() {
    manifest_refused(|f| f.manifest["database_sha256"] = json!("db.json"));
}

#[test]
fn open_refuses_another_schema() {
    manifest_refused(|f| f.manifest["schema"] = json!("sledgehammer.address-package/2"));
}

#[test]
fn open_refuses_another_target() {
    manifest_refused(|f| f.manifest["target"] = json!("x86_64-unknown-linux-gnu"));
}

#[test]
fn open_refuses_a_manifest_for_another_library() {
    let f = baseline();
    let (m, p) = f.files();
    assert_eq!(
        refused(Package::open(&m, &p, "demo.other", &build())),
        MANIFEST_REFUSED
    );
}

#[test]
fn open_refuses_a_library_that_is_not_an_identifier() {
    let mut f = baseline();
    f.manifest["library"] = json!("demo health");
    let (m, p) = f.files();
    assert_eq!(
        refused(Package::open(&m, &p, "demo health", &build())),
        MANIFEST_REFUSED
    );
}

#[test]
fn open_refuses_a_manifest_for_another_build() {
    manifest_refused(|f| f.manifest["build"] = json!(digest(0x99)));
}

#[test]
fn open_refuses_a_build_that_is_not_a_lowercase_digest() {
    let upper = build().to_uppercase();
    let mut f = baseline();
    f.manifest["build"] = json!(upper);
    let (m, p) = f.files();
    assert_eq!(
        refused(Package::open(&m, &p, LIBRARY, &upper)),
        MANIFEST_REFUSED
    );
}

#[test]
fn open_refuses_release_zero() {
    manifest_refused(|f| {
        f.manifest["release"] = json!(0);
        f.manifest["parent_sha256"] = json!(digest(0xaa));
        f.table_version = 0;
    });
}

#[test]
fn open_refuses_a_manifest_without_symbols() {
    manifest_refused(|f| f.manifest["symbols"] = json!([]));
}

#[test]
fn open_refuses_symbols_out_of_id_order() {
    manifest_refused(|f| f.manifest["symbols"].as_array_mut().unwrap().swap(0, 1));
}

#[test]
fn open_refuses_two_symbols_with_one_id() {
    manifest_refused(|f| f.set("health.table", "id", json!(10)));
}

#[test]
fn open_refuses_a_first_release_with_a_parent() {
    manifest_refused(|f| f.manifest["parent_sha256"] = json!(digest(0xaa)));
}

#[test]
fn open_refuses_a_later_release_without_a_parent() {
    manifest_refused(|f| {
        f.manifest["release"] = json!(2);
        f.table_version = 2;
    });
}

#[test]
fn open_refuses_a_parent_that_is_not_a_digest() {
    manifest_refused(|f| {
        f.manifest["release"] = json!(2);
        f.manifest["parent_sha256"] = json!(digest(0xaa).to_uppercase());
        f.table_version = 2;
    });
}

#[test]
fn open_refuses_a_payload_digest_that_does_not_match() {
    let f = baseline();
    let (m, mut p) = f.files();
    p.push(0);
    assert_eq!(
        refused(Package::open(&m, &p, LIBRARY, &build())),
        MANIFEST_REFUSED
    );
}

#[test]
fn open_refuses_unknown_manifest_and_symbol_fields() {
    let mut f = baseline();
    f.manifest["signed_by"] = json!("someone");
    assert!(refused(f.open()).contains("unknown field `signed_by`"));
    let mut f = baseline();
    f.set("health.get", "address", json!(4352));
    assert!(refused(f.open()).contains("unknown field `address`"));
}

// ---- 3. open: the table header -----------------------------------------------------

fn header_refused(edit: impl FnOnce(&mut Fixture)) {
    let mut f = baseline();
    edit(&mut f);
    assert_eq!(refused(f.open()), HEADER_REFUSED);
}

#[test]
fn open_refuses_a_table_for_another_build() {
    header_refused(|f| f.table_build = [0x11; 32]);
}

#[test]
fn open_refuses_a_table_version_other_than_the_release() {
    header_refused(|f| f.table_version = 2);
}

#[test]
fn open_refuses_a_table_whose_ids_do_not_start_at_one() {
    header_refused(|f| f.records.iter_mut().for_each(|r| r.id += 1));
}

#[test]
fn open_refuses_more_or_fewer_table_entries_than_symbols() {
    header_refused(|f| {
        let mut extra = f.records[5].clone();
        extra.id = 7;
        extra.name = Some("world.extra".to_owned());
        f.records.push(extra);
    });
    header_refused(|f| {
        f.records.pop();
    });
}

#[test]
fn open_refuses_a_table_with_a_hole_in_its_slots() {
    // Six entries and six names, but seven slots.
    header_refused(|f| f.records[5].id = 7);
}

#[test]
fn open_refuses_a_slot_that_is_named_but_empty() {
    // Six slots and six names, but five entries.
    let f = baseline();
    let mut payload = f.payload();
    let meta = section(&payload, layout::TAG_META);
    payload[meta.start + 2 * 4] &= !(layout::META_PRESENT as u8);
    reseal(&mut payload);
    assert_eq!(refused(f.open_payload(&payload)), HEADER_REFUSED);
}

#[test]
fn open_refuses_a_table_entry_without_a_name() {
    header_refused(|f| f.records[2].name = None);
}

// ---- 4. open: each symbol ----------------------------------------------------------

fn symbol_refused(key: &str, edit: impl FnOnce(&mut Fixture)) {
    let mut f = baseline();
    edit(&mut f);
    assert_eq!(refused(f.open()), invalid(key));
}

#[test]
fn open_refuses_a_symbol_the_table_does_not_name() {
    let mut f = baseline();
    f.record("world.clock").name = Some("world.time".to_owned());
    assert_eq!(refused(f.open()), "missing world.clock");
}

#[test]
fn open_refuses_a_domain_dictionary_with_an_unused_name() {
    // The writer adds only used domains, so point a second dictionary entry at a name
    // the first one already has: two entries, one domain in use.
    let mut f = baseline();
    f.rename("world.legacy", "world.relic");
    f.record("world.relic").domain = Some("waste".to_owned());
    f.set("world.relic", "domain", json!("world"));
    let mut payload = f.payload();
    let strs = section(&payload, layout::TAG_STRS);
    let at = strs.start
        + payload[strs.clone()]
            .windows(5)
            .position(|w| w == b"waste")
            .unwrap();
    payload[at..at + 5].copy_from_slice(b"world");
    reseal(&mut payload);
    assert_eq!(
        refused(f.open_payload(&payload)),
        "unexpected domain dictionary"
    );
}

#[test]
fn open_refuses_field_metadata_of_the_wrong_shape() {
    // A field without owner and width.
    symbol_refused("world.stats.hp", |f| {
        f.set("world.stats.hp", "owner", json!(null));
        f.set("world.stats.hp", "width", json!(null));
    });
    // A field with an owner but no width.
    symbol_refused("world.stats.hp", |f| {
        f.set("world.stats.hp", "width", json!(null))
    });
    // A width that is not 1, 2, 4 or 8.
    for width in [0, 3, 16] {
        symbol_refused("world.stats.hp", |f| {
            f.set("world.stats.hp", "width", json!(width))
        });
    }
    // An owner that is not an identifier.
    symbol_refused("world.stats.hp", |f| {
        f.set("world.stats.hp", "owner", json!("Stats Block"))
    });
    // Owner and width on a function, and a width alone on data.
    symbol_refused("health.get", |f| {
        f.set("health.get", "owner", json!("Health"));
        f.set("health.get", "width", json!(4));
    });
    symbol_refused("world.clock", |f| f.set("world.clock", "width", json!(8)));
}

#[test]
fn open_accepts_every_field_width() {
    for width in [1, 2, 4, 8] {
        let mut f = baseline();
        f.set("world.stats.hp", "width", json!(width));
        assert!(f.open().is_ok(), "width {width}");
    }
}

#[test]
fn open_refuses_keys_that_are_not_dotted_identifiers() {
    symbol_refused("world.clock!", |f| f.rename("world.clock", "world.clock!"));
    symbol_refused("worldclock", |f| f.rename("world.clock", "worldclock"));
}

#[test]
fn open_refuses_a_domain_that_is_not_an_identifier() {
    // `world..x` passes the table's domain check but not the identifier rule.
    symbol_refused("world.clock", |f| f.move_domain("world.clock", "world..x"));
}

#[test]
fn open_refuses_a_domain_the_table_refuses() {
    // `World` is an identifier but not a table domain (lowercase only).
    symbol_refused("world.clock", |f| f.move_domain("world.clock", "World"));
}

#[test]
fn open_refuses_id_zero_and_revision_zero() {
    symbol_refused("health.get", |f| f.set("health.get", "id", json!(0)));
    symbol_refused("health.get", |f| {
        f.set("health.get", "contract_revision", json!(0))
    });
}

#[test]
fn open_refuses_a_duplicate_key() {
    // Two available data symbols with one key: the table names the second slot
    // otherwise, so both symbols find the first slot and agree with it.
    let mut f = baseline();
    f.make_available("world.legacy", 0x9100);
    f.set("world.legacy", "contract_sha256", json!(digest(0x16)));
    f.set("world.legacy", "key", json!("world.clock"));
    f.record("world.legacy").name = Some("world.relic".to_owned());
    assert_eq!(refused(f.open()), invalid("world.clock"));
}

#[test]
fn open_refuses_two_keys_that_name_one_slot() {
    // Two available data symbols, the second one's name pointed at the first one's slot.
    let mut f = baseline();
    f.make_available("world.legacy", 0x9100);
    f.set("world.legacy", "contract_sha256", json!(digest(0x16)));
    let mut payload = f.payload();
    let names = section(&payload, layout::TAG_NAME);
    let strs = section(&payload, layout::TAG_STRS);
    let mut patched = false;
    for at in names.step_by(layout::NAME_ENTRY_LEN) {
        let off = strs.start + u32_at(&payload, at + 12) as usize;
        let len = u32_at(&payload, at + 16) as usize;
        if &payload[off..off + len] == b"world.legacy" {
            payload[at + 8..at + 12].copy_from_slice(&2u32.to_le_bytes()); // world.clock
            patched = true;
        }
    }
    assert!(patched);
    reseal(&mut payload);
    assert_eq!(refused(f.open_payload(&payload)), invalid("world.legacy"));
}

#[test]
fn open_refuses_commitments_that_are_not_digests() {
    symbol_refused("health.get", |f| {
        f.set(
            "health.get",
            "record_sha256",
            json!(digest(0xab).to_uppercase()),
        )
    });
    symbol_refused("health.get", |f| {
        f.set("health.get", "contract_sha256", json!("abc"))
    });
}

#[test]
fn open_refuses_an_available_symbol_without_a_contract() {
    symbol_refused("world.clock", |f| {
        f.set("world.clock", "contract_sha256", json!(null))
    });
}

#[test]
fn open_ties_the_record_commitment_to_bound_functions_and_vtables() {
    // A function or vtable with a contract needs a record commitment.
    symbol_refused("health.get", |f| {
        f.set("health.get", "record_sha256", json!(null))
    });
    symbol_refused("health.table", |f| {
        f.set("health.table", "record_sha256", json!(null))
    });
    // Data and fields never carry one.
    symbol_refused("world.clock", |f| {
        f.set("world.clock", "record_sha256", json!(digest(3)))
    });
    symbol_refused("world.stats.hp", |f| {
        f.set("world.stats.hp", "record_sha256", json!(digest(4)))
    });
    // A held function that was never bound carries neither.
    let mut f = baseline();
    f.set("health.set", "record_sha256", json!(null));
    f.set("health.set", "contract_sha256", json!(null));
    assert!(f.open().is_ok());
    symbol_refused("health.set", |f| {
        f.set("health.set", "contract_sha256", json!(null))
    });
}

#[test]
fn open_refuses_table_entries_with_hook_or_prologue() {
    symbol_refused("health.get", |f| {
        f.record("health.get").hook = Some(HookPreference::InlinePrologue)
    });
    symbol_refused("health.get", |f| {
        f.record("health.get").prologue = Some(BytePattern::parse("48 89 5C 24 08").unwrap());
    });
}

#[test]
fn open_refuses_shared_code_on_anything_but_an_available_function() {
    let mut f = baseline();
    f.record("health.get").icf_shared = true;
    assert!(f.open().is_ok());
    symbol_refused("world.clock", |f| f.record("world.clock").icf_shared = true);
    symbol_refused("health.set", |f| f.record("health.set").icf_shared = true);
}

#[test]
fn open_refuses_a_table_entry_of_another_kind() {
    symbol_refused("world.clock", |f| {
        f.record("world.clock").kind = TargetKind::Vtable
    });
}

#[test]
fn open_refuses_a_table_entry_in_another_domain() {
    symbol_refused("world.clock", |f| {
        f.record("world.clock").domain = Some("health".to_owned())
    });
    symbol_refused("world.clock", |f| f.record("world.clock").domain = None);
}

#[test]
fn open_refuses_quarantine_that_disagrees_with_the_status() {
    symbol_refused("world.clock", |f| {
        f.record("world.clock").quarantined = true
    });
    symbol_refused("health.set", |f| {
        let r = f.record("health.set");
        r.quarantined = false;
        r.value = 0x1200;
    });
}

#[test]
fn open_refuses_a_quarantined_entry_with_a_value() {
    // The writer zeroes a quarantined value, so set it in the bytes.
    let f = baseline();
    let mut payload = f.payload();
    let rva = section(&payload, layout::TAG_RVA);
    let slot = 4; // health.set
    payload[rva.start + slot * 4..rva.start + slot * 4 + 4]
        .copy_from_slice(&0x1200u32.to_le_bytes());
    reseal(&mut payload);
    assert_eq!(refused(f.open_payload(&payload)), invalid("health.set"));
}

#[test]
fn open_refuses_an_available_address_of_zero() {
    symbol_refused("world.clock", |f| f.record("world.clock").value = 0);
}

#[test]
fn open_bounds_field_offsets() {
    let mut f = baseline();
    f.record("world.stats.hp").value = 0;
    assert!(f.open().is_ok(), "offset zero is a field");
    let mut f = baseline();
    f.record("world.stats.hp").value = MAX_FIELD_OFFSET;
    assert!(f.open().is_ok());
    symbol_refused("world.stats.hp", |f| {
        f.record("world.stats.hp").value = MAX_FIELD_OFFSET + 1
    });
}

// ---- 5. open_parent ----------------------------------------------------------------

/// Opens release 2 over a release 1, each edited from the baseline, then checks the pair.
fn lineage(
    parent: impl FnOnce(&mut Fixture),
    child: impl FnOnce(&mut Fixture),
) -> Result<Package, String> {
    let mut old = baseline();
    parent(&mut old);
    let (old_manifest, old_payload) = old.files();
    let mut new = baseline();
    new.manifest["release"] = json!(2);
    new.manifest["parent_sha256"] = json!(sha256(&old_manifest));
    new.table_version = 2;
    child(&mut new);
    let current = new
        .open()
        .unwrap_or_else(|e| panic!("the current release must open: {e}"));
    current.open_parent(&old_manifest, &old_payload)
}

fn incompatible(key: &str, parent: impl FnOnce(&mut Fixture), child: impl FnOnce(&mut Fixture)) {
    assert_eq!(
        refused(lineage(parent, child)),
        format!("incompatible parent identity {key}")
    );
}

#[test]
fn open_parent_accepts_an_unchanged_successor() {
    let previous = lineage(|_| {}, |_| {}).unwrap();
    assert_eq!(previous.manifest().release, 1);
    assert_eq!(previous.manifest().symbols.len(), 6);
}

#[test]
fn open_parent_refuses_other_bytes() {
    let old = baseline();
    let (old_manifest, old_payload) = old.files();
    let mut new = baseline();
    new.manifest["release"] = json!(2);
    new.manifest["parent_sha256"] = json!(sha256(&old_manifest));
    new.table_version = 2;
    let current = new.open().unwrap();
    let mut reformatted = old_manifest.clone();
    reformatted.push(b'\n');
    assert_eq!(
        refused(current.open_parent(&reformatted, &old_payload)),
        "expected exact parent manifest"
    );
    assert!(current.open_parent(&old_manifest, &old_payload).is_ok());
}

#[test]
fn open_parent_refuses_a_release_that_is_not_the_next() {
    let r = lineage(
        |_| {},
        |f| {
            f.manifest["release"] = json!(3);
            f.table_version = 3;
        },
    );
    assert_eq!(refused(r), "nonconsecutive parent release");
}

#[test]
fn open_parent_refuses_a_parent_of_another_library() {
    let r = lineage(|f| f.manifest["library"] = json!("demo.other"), |_| {});
    assert_eq!(refused(r), MANIFEST_REFUSED);
}

#[test]
fn open_parent_refuses_an_omitted_identity() {
    let r = lineage(
        |f| {
            let mut extra = symbol(40, "world.extra", "data", "world", "retired");
            extra["contract_revision"] = json!(1);
            f.records.push(record_for(&extra, 7, 0));
            f.manifest["symbols"].as_array_mut().unwrap().push(extra);
        },
        |_| {},
    );
    assert_eq!(refused(r), "parent identity omitted");
}

#[test]
fn open_parent_refuses_a_changed_identity() {
    incompatible(
        "world.clock",
        |_| {},
        |f| f.rename("world.clock", "world.time"),
    );
    incompatible(
        "world.legacy",
        |_| {},
        |f| {
            f.set("world.legacy", "kind", json!("vtable"));
            f.record("world.legacy").kind = TargetKind::Vtable;
        },
    );
    incompatible(
        "world.clock",
        |_| {},
        |f| f.move_domain("world.clock", "health"),
    );
    incompatible(
        "world.stats.hp",
        |_| {},
        |f| f.set("world.stats.hp", "owner", json!("Body")),
    );
    incompatible(
        "world.stats.hp",
        |_| {},
        |f| f.set("world.stats.hp", "width", json!(8)),
    );
}

#[test]
fn open_parent_refuses_a_lower_revision() {
    incompatible(
        "health.table",
        |_| {},
        |f| f.set("health.table", "contract_revision", json!(1)),
    );
}

#[test]
fn open_parent_refuses_a_revived_retirement() {
    incompatible(
        "world.legacy",
        |_| {},
        |f| f.set("world.legacy", "status", json!("held")),
    );
}

#[test]
fn open_parent_freezes_held_and_retired_successors() {
    // Revision.
    incompatible(
        "health.set",
        |_| {},
        |f| f.set("health.set", "contract_revision", json!(2)),
    );
    // Contract commitment, held and retired.
    incompatible(
        "world.clock",
        |f| {
            f.hold("world.clock");
            f.set("world.clock", "contract_sha256", json!(null));
        },
        |f| f.hold("world.clock"),
    );
    incompatible(
        "world.legacy",
        |_| {},
        |f| f.set("world.legacy", "contract_sha256", json!(digest(0x16))),
    );
    // Record commitment.
    incompatible(
        "health.set",
        |_| {},
        |f| f.set("health.set", "record_sha256", json!(digest(6))),
    );
}

#[test]
fn open_parent_refuses_a_new_contract_at_the_same_revision() {
    incompatible(
        "world.clock",
        |_| {},
        |f| f.set("world.clock", "contract_sha256", json!(digest(0x23))),
    );
}

#[test]
fn open_parent_accepts_the_allowed_transitions() {
    // Held and never bound, then available with a first contract.
    assert!(lineage(
        |f| {
            f.hold("world.clock");
            f.set("world.clock", "contract_sha256", json!(null));
        },
        |_| {},
    )
    .is_ok());
    // Available, then held with revision and commitments kept.
    assert!(lineage(|_| {}, |f| f.hold("health.get")).is_ok());
    // A higher revision with a new contract.
    assert!(lineage(
        |_| {},
        |f| {
            f.set("health.get", "contract_revision", json!(2));
            f.set("health.get", "contract_sha256", json!(digest(0x21)));
        },
    )
    .is_ok());
    // A new record under the same reviewed contract.
    assert!(lineage(
        |_| {},
        |f| f.set("health.get", "record_sha256", json!(digest(0x31))),
    )
    .is_ok());
}

// ---- 6. lookup ---------------------------------------------------------------------

fn by_key(key: &str, kind: TargetKind, domain: &str, revision: u32) -> Dependency {
    Dependency {
        key: Some(key.to_owned()),
        id: None,
        kind,
        domain: domain.to_owned(),
        contract_revision: revision,
        contract_sha256: None,
        optional: false,
    }
}

fn by_id(id: u64, kind: TargetKind, domain: &str, revision: u32) -> Dependency {
    Dependency {
        key: None,
        id: Some(id),
        ..by_key("unused.key", kind, domain, revision)
    }
}

fn opened() -> Package {
    baseline().open().unwrap()
}

#[test]
fn lookup_answers_each_kind_by_key_and_by_id() {
    let p = opened();
    for (key, id, kind, domain, revision, value) in [
        ("health.get", 10, TargetKind::Function, "health", 1, 0x1100),
        ("health.table", 11, TargetKind::Vtable, "health", 2, 0x8000),
        ("world.clock", 20, TargetKind::Data, "world", 1, 0x9000),
        (
            "world.stats.hp",
            21,
            TargetKind::FieldOffset,
            "world",
            1,
            0x20,
        ),
    ] {
        assert_eq!(
            p.lookup(LIBRARY, &by_key(key, kind, domain, revision)),
            Ok(value)
        );
        assert_eq!(
            p.lookup(LIBRARY, &by_id(id, kind, domain, revision)),
            Ok(value)
        );
    }
}

#[test]
fn lookup_refuses_with_a_reason() {
    let p = opened();
    let good = || by_key("health.get", TargetKind::Function, "health", 1);
    assert_eq!(p.lookup("demo.other", &good()), Err("wrong_library"));
    let both = Dependency {
        id: Some(10),
        ..good()
    };
    assert_eq!(p.lookup(LIBRARY, &both), Err("invalid_selector"));
    let neither = Dependency {
        key: None,
        ..good()
    };
    assert_eq!(p.lookup(LIBRARY, &neither), Err("invalid_selector"));
    let unknown = by_key("health.max", TargetKind::Function, "health", 1);
    assert_eq!(p.lookup(LIBRARY, &unknown), Err("missing"));
    let unknown = by_id(12, TargetKind::Function, "health", 1);
    assert_eq!(p.lookup(LIBRARY, &unknown), Err("missing"));
    let kind = by_key("health.get", TargetKind::Data, "health", 1);
    assert_eq!(p.lookup(LIBRARY, &kind), Err("wrong_kind"));
    let domain = by_key("health.get", TargetKind::Function, "world", 1);
    assert_eq!(p.lookup(LIBRARY, &domain), Err("wrong_domain"));
    let revision = by_key("health.get", TargetKind::Function, "health", 2);
    assert_eq!(p.lookup(LIBRARY, &revision), Err("wrong_contract"));
    let held = by_id(30, TargetKind::Function, "health", 1);
    assert_eq!(p.lookup(LIBRARY, &held), Err("held"));
    let retired = by_key("world.legacy", TargetKind::Data, "world", 3);
    assert_eq!(p.lookup(LIBRARY, &retired), Err("retired"));
}

#[test]
fn lookup_honours_a_pinned_contract_digest() {
    let p = opened();
    let pinned = |key: &str, kind, domain: &str, revision, pin: String| Dependency {
        contract_sha256: Some(pin),
        ..by_key(key, kind, domain, revision)
    };
    let get = |pin| pinned("health.get", TargetKind::Function, "health", 1, pin);
    assert_eq!(p.lookup(LIBRARY, &get(digest(0x11))), Ok(0x1100));
    assert_eq!(p.lookup(LIBRARY, &get(digest(0x21))), Err("wrong_contract"));
    // Checked before the status, also against a symbol with no commitment.
    let retired = pinned("world.legacy", TargetKind::Data, "world", 3, digest(0x16));
    assert_eq!(p.lookup(LIBRARY, &retired), Err("wrong_contract"));
    let held = pinned(
        "health.set",
        TargetKind::Function,
        "health",
        1,
        digest(0x15),
    );
    assert_eq!(p.lookup(LIBRARY, &held), Err("held"));
    // Without a pin nothing changes.
    let field = by_id(21, TargetKind::FieldOffset, "world", 1);
    assert_eq!(field.contract_sha256, None);
    assert_eq!(p.lookup(LIBRARY, &field), Ok(0x20));
}

#[test]
fn a_dependency_reads_the_pin_from_json_and_defaults_it_to_none() {
    let old: Dependency = serde_json::from_value(
        json!({"key":"health.get","kind":"function","domain":"health","contract_revision":1}),
    )
    .unwrap();
    assert_eq!(old.contract_sha256, None);
    let pinned: Dependency = serde_json::from_value(json!({"id":10,"kind":"function",
        "domain":"health","contract_revision":1,"contract_sha256":digest(0x11)}))
    .unwrap();
    assert_eq!(pinned.contract_sha256, Some(digest(0x11)));
    assert_eq!(opened().lookup(LIBRARY, &pinned), Ok(0x1100));
}

// ---- 7. check ----------------------------------------------------------------------

fn feature(name: &str, dependencies: Vec<Dependency>) -> Feature {
    Feature {
        name: name.to_owned(),
        dependencies,
    }
}

fn requirements(features: Vec<Feature>) -> Requirements {
    Requirements {
        library: LIBRARY.to_owned(),
        features,
    }
}

fn get() -> Dependency {
    by_key("health.get", TargetKind::Function, "health", 1)
}

#[test]
fn check_refuses_invalid_requirements() {
    let p = opened();
    let refused = |r: Requirements| match p.check(&r) {
        Ok(_) => panic!("accepted"),
        Err(e) => e,
    };
    let mut other = requirements(vec![feature("read", vec![get()])]);
    other.library = "demo.other".to_owned();
    assert_eq!(refused(other), "wrong library or empty requirements");
    assert_eq!(
        refused(requirements(vec![])),
        "wrong library or empty requirements"
    );
    for features in [
        vec![feature(" ", vec![get()])],
        vec![feature("read", vec![get()]), feature("read", vec![get()])],
        vec![feature("read", vec![])],
    ] {
        assert_eq!(
            refused(requirements(features)),
            "invalid or duplicate feature"
        );
    }
    let both = Dependency {
        id: Some(10),
        ..get()
    };
    let neither = Dependency { key: None, ..get() };
    let bad_key = by_key("health get", TargetKind::Function, "health", 1);
    let id_zero = by_id(0, TargetKind::Function, "health", 1);
    let revision_zero = by_key("health.get", TargetKind::Function, "health", 0);
    let bad_domain = by_key("health.get", TargetKind::Function, "health..x", 1);
    let bad_pin = Dependency {
        contract_sha256: Some(digest(0xab).to_uppercase()),
        ..get()
    };
    for d in [
        both,
        neither,
        bad_key,
        id_zero,
        revision_zero,
        bad_domain,
        bad_pin,
    ] {
        assert_eq!(
            refused(requirements(vec![feature("read", vec![d])])),
            "invalid dependency"
        );
    }
}

#[test]
fn check_decides_each_feature_on_its_own() {
    let p = opened();
    let optional_missing = Dependency {
        optional: true,
        ..by_key("health.max", TargetKind::Function, "health", 1)
    };
    let held = by_id(30, TargetKind::Function, "health", 1);
    let pinned = Dependency {
        contract_sha256: Some(digest(0x14)),
        ..by_id(21, TargetKind::FieldOffset, "world", 1)
    };
    let r = requirements(vec![
        feature("read", vec![get(), optional_missing, pinned]),
        feature("write", vec![get(), held]),
    ]);
    let report = p.check(&r).unwrap();
    assert!(!report.compatible);
    assert!(report.features[0].enabled);
    assert!(!report.features[1].enabled);
    let reasons: Vec<Vec<Option<&str>>> = report
        .features
        .iter()
        .map(|f| f.dependencies.iter().map(|d| d.reason).collect())
        .collect();
    assert_eq!(
        reasons,
        [vec![None, Some("missing"), None], vec![None, Some("held")]]
    );

    // The report carries selectors and reasons only, never a location.
    let json = serde_json::to_value(&report).unwrap();
    let keys = |v: &Value| {
        let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&json), ["compatible", "features"]);
    assert_eq!(
        keys(&json["features"][0]),
        ["dependencies", "enabled", "name"]
    );
    for d in json["features"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["dependencies"].as_array().unwrap())
    {
        assert_eq!(keys(d), ["id", "key", "optional", "reason"]);
    }
    let text = json.to_string();
    for location in ["4352", "32768", "36864"] {
        assert!(!text.contains(location), "{text}");
    }

    // Compatible only when every feature is.
    let r = requirements(vec![
        feature("read", vec![get()]),
        feature("ui", vec![get()]),
    ]);
    assert!(p.check(&r).unwrap().compatible);
}

// ---- 8. open_verified --------------------------------------------------------------

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn policy<'a>(key: &SigningKey) -> PublisherPolicy<'a> {
    PublisherPolicy {
        public_key: key.verifying_key().to_bytes(),
        minimum_release: None,
        expected_parent: None,
    }
}

fn verify(
    manifest: &[u8],
    payload: &[u8],
    policy: &PublisherPolicy<'_>,
    signature: &[u8],
) -> Result<Package, String> {
    Package::open_verified(manifest, payload, LIBRARY, &build(), policy, signature)
}

#[test]
fn open_verified_authenticates_the_exact_manifest_bytes() {
    let key = signer(1);
    let (manifest, payload) = baseline().files();
    let signature = key.sign(&manifest).to_bytes();
    assert!(verify(&manifest, &payload, &policy(&key), &signature).is_ok());

    // One byte changed, still the same JSON and the same payload.
    let mut altered = manifest.clone();
    let space = altered.iter().position(|b| *b == b' ').unwrap();
    altered[space] = b'\t';
    assert!(Package::open(&altered, &payload, LIBRARY, &build()).is_ok());
    assert_eq!(
        refused(verify(&altered, &payload, &policy(&key), &signature)),
        "publisher signature verification failed"
    );
    assert_eq!(
        refused(verify(&manifest, &payload, &policy(&signer(2)), &signature)),
        "publisher signature verification failed"
    );
    assert_eq!(
        refused(verify(&manifest, &payload, &policy(&key), &signature[..63])),
        "expected 64-byte Ed25519 signature"
    );
    let bad_key = (0u8..=255)
        .map(|b| [b; 32])
        .find(|k| VerifyingKey::from_bytes(k).is_err())
        .unwrap();
    let mut invalid_key = policy(&key);
    invalid_key.public_key = bad_key;
    assert_eq!(
        refused(verify(&manifest, &payload, &invalid_key, &signature)),
        "invalid publisher key"
    );
    // A valid signature does not excuse an invalid package.
    let mut other = payload.clone();
    other.push(0);
    assert_eq!(
        refused(verify(&manifest, &other, &policy(&key), &signature)),
        MANIFEST_REFUSED
    );
}

/// A signed release 2 over the baseline, with the parent digest.
fn signed_successor(key: &SigningKey) -> (Vec<u8>, Vec<u8>, Vec<u8>, String) {
    let (parent, _) = baseline().files();
    let mut f = baseline();
    f.manifest["release"] = json!(2);
    f.manifest["parent_sha256"] = json!(sha256(&parent));
    f.table_version = 2;
    let (manifest, payload) = f.files();
    let signature = key.sign(&manifest).to_bytes().to_vec();
    (manifest, payload, signature, sha256(&parent))
}

#[test]
fn open_verified_enforces_the_release_floor() {
    let key = signer(3);
    let (manifest, payload, signature, _) = signed_successor(&key);
    let floor = |n| PublisherPolicy {
        minimum_release: Some(n),
        ..policy(&key)
    };
    let below = "release below minimum or invalid minimum";
    assert_eq!(
        refused(verify(&manifest, &payload, &floor(0), &signature)),
        below
    );
    assert_eq!(
        refused(verify(&manifest, &payload, &floor(3), &signature)),
        below
    );
    assert!(verify(&manifest, &payload, &floor(2), &signature).is_ok());
    assert!(verify(&manifest, &payload, &floor(1), &signature).is_ok());
}

fn expecting<'a>(key: &SigningKey, hash: &'a str) -> PublisherPolicy<'a> {
    PublisherPolicy {
        expected_parent: Some(hash),
        ..policy(key)
    }
}

#[test]
fn open_verified_enforces_the_expected_parent() {
    let key = signer(4);
    let (manifest, payload, signature, parent) = signed_successor(&key);
    assert!(verify(&manifest, &payload, &expecting(&key, &parent), &signature).is_ok());
    let other = digest(0xaa);
    assert_eq!(
        refused(verify(
            &manifest,
            &payload,
            &expecting(&key, &other),
            &signature
        )),
        "unexpected parent manifest"
    );
    // A first release has no parent to match.
    let (first, first_payload) = baseline().files();
    let first_signature = key.sign(&first).to_bytes();
    assert_eq!(
        refused(verify(
            &first,
            &first_payload,
            &expecting(&key, &parent),
            &first_signature
        )),
        "unexpected parent manifest"
    );
}
