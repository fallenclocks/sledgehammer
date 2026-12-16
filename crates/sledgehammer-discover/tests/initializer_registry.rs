//! Registries built by static initializers, on a generated image (N12).
//!
//! The fixture is laid out the way an MSVC program is: a start-up function calls
//! `_initterm(first, last)` over a table of initializer pointers, and the initializers
//! register functions by name with a registrar, register functions by hash with
//! another, build a class with a fluent builder chain, and call an unrelated helper
//! with mixed arguments.

use sledgehammer_discover::initializers::{
    builder_chains, evaluate_initializer, find_initializer_tables, initializer_calls,
    registered_functions, registrars, ArgValue, NameKind,
};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::PeImage;

/// Small x64 assembler for the fixture: RIP-relative `lea` into a register, and the
/// handful of other instructions the initializers use.
struct Asm {
    blob: Blob,
    at: usize,
}

impl Asm {
    fn new(blob: Blob) -> Self {
        Self { blob, at: 0 }
    }

    fn here(&self) -> u32 {
        self.blob.rva + self.at as u32
    }

    fn bytes(&mut self, b: &[u8]) {
        self.blob.put(self.at, b);
        self.at += b.len();
    }

    /// `lea reg, [rip + target]` for rcx (1), rdx (2), r8 (8) or r9 (9).
    fn lea(&mut self, reg: u8, target: u32) {
        let rex = if reg >= 8 { 0x4C } else { 0x48 };
        let modrm = ((reg & 7) << 3) | 5;
        let next = i64::from(self.here()) + 7;
        let disp = (i64::from(target) - next) as i32;
        self.bytes(&[rex, 0x8D, modrm]);
        self.bytes(&disp.to_le_bytes());
    }

    fn call(&mut self, target: u32) {
        let next = i64::from(self.here()) + 5;
        let disp = (i64::from(target) - next) as i32;
        self.bytes(&[0xE8]);
        self.bytes(&disp.to_le_bytes());
    }

    fn mov_ecx_imm(&mut self, v: u32) {
        self.bytes(&[0xB9]);
        self.bytes(&v.to_le_bytes());
    }

    fn mov_r8d_imm(&mut self, v: u32) {
        self.bytes(&[0x41, 0xB8]);
        self.bytes(&v.to_le_bytes());
    }

    fn mov_rcx_rax(&mut self) {
        self.bytes(&[0x48, 0x89, 0xC1]);
    }

    fn mov_rbx_rax(&mut self) {
        self.bytes(&[0x48, 0x89, 0xC3]);
    }

    fn mov_rcx_rbx(&mut self) {
        self.bytes(&[0x48, 0x89, 0xD9]);
    }

    fn enter(&mut self) {
        self.bytes(&[0x48, 0x83, 0xEC, 0x28]);
    }

    fn leave(&mut self) {
        self.bytes(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    }

    /// Starts a new function on a 16-byte boundary and returns its RVA.
    fn function(&mut self) -> u32 {
        self.at = self.at.next_multiple_of(16);
        self.here()
    }
}

struct Fixture {
    file: Vec<u8>,
    registrar: u32,
    hash_registrar: u32,
    helper: u32,
    class_fn: u32,
    method_fn: u32,
    field_fn: u32,
    /// `(name, function)` for every function registered by name.
    named: Vec<(String, u32)>,
    /// `(hash, function)` for every function registered by hash.
    hashed: Vec<(u64, u32)>,
    heal: u32,
    first: u32,
    last: u32,
    initializers: Vec<u32>,
}

fn fixture() -> Fixture {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let image_base = sledgehammer_scan::testing::DEFAULT_IMAGE_BASE;

    // Strings.
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut names = Vec::new();
    let mut at = 0;
    for i in 0..12 {
        let name = format!("Console.Command{i}");
        names.push((name.clone(), rdata.put_cstr(at, &name)));
        at += 32;
    }
    let player = rdata.put_cstr(at, "Player");
    let heal_name = rdata.put_cstr(at + 16, "heal");
    let health_name = rdata.put_cstr(at + 32, "health");

    let mut asm = Asm::new(Blob::code(text_rva, 0x4000));
    // Leaf functions: the registrars, the builder methods, an unrelated helper, the
    // CRT's table walker and the registered functions themselves are all just `ret`.
    let leaf = |asm: &mut Asm| {
        let f = asm.function();
        asm.bytes(&[0xC3]);
        f
    };
    let initterm = leaf(&mut asm);
    let registrar = leaf(&mut asm);
    let hash_registrar = leaf(&mut asm);
    let helper = leaf(&mut asm);
    let class_fn = leaf(&mut asm);
    let method_fn = leaf(&mut asm);
    let field_fn = leaf(&mut asm);
    let heal = leaf(&mut asm);
    let targets: Vec<u32> = (0..names.len()).map(|_| leaf(&mut asm)).collect();
    let hashed_targets: Vec<u32> = (0..5).map(|_| leaf(&mut asm)).collect();

    let mut initializers = Vec::new();
    let mut named = Vec::new();
    // Registration by name: register("Console.CommandN", &fnN), one per initializer,
    // with an unrelated helper call in between that carries mixed arguments.
    for (i, ((name, name_rva), target)) in names.iter().zip(&targets).enumerate() {
        let f = asm.function();
        asm.enter();
        if i % 3 == 0 {
            asm.mov_ecx_imm(i as u32);
            asm.lea(2, *name_rva);
            asm.call(helper);
        }
        asm.lea(2, *target);
        asm.lea(1, *name_rva);
        asm.call(registrar);
        asm.leave();
        initializers.push(f);
        named.push((name.clone(), *target));
    }
    // Registration by hash: register_hash(0x9E3779B9 * k, &fn).
    let mut hashed = Vec::new();
    for (k, target) in hashed_targets.iter().enumerate() {
        let f = asm.function();
        asm.enter();
        let hash = 0x9E37_79B9u32.wrapping_mul(k as u32 + 1);
        asm.mov_ecx_imm(hash);
        asm.lea(2, *target);
        asm.call(hash_registrar);
        asm.leave();
        initializers.push(f);
        hashed.push((u64::from(hash), *target));
    }
    // A builder chain: Class("Player").method("heal", &heal).field("health", 0x280),
    // with the builder kept in rbx between the last two calls.
    let builder = asm.function();
    asm.enter();
    asm.lea(1, player);
    asm.call(class_fn);
    asm.mov_rcx_rax();
    asm.lea(2, heal_name);
    asm.lea(8, heal);
    asm.call(method_fn);
    asm.mov_rbx_rax();
    asm.mov_rcx_rbx();
    asm.lea(2, health_name);
    asm.mov_r8d_imm(0x280);
    asm.call(field_fn);
    asm.leave();
    initializers.push(builder);

    // The initializer table in .data: an empty slot first, as the CRT's sentinels are.
    let mut data = Blob::data(data_rva, 0x1000);
    data.put_u64(0, 0);
    for (i, f) in initializers.iter().enumerate() {
        data.put_u64(8 + 8 * i, image_base + u64::from(*f));
    }
    let first = data_rva;
    let last = data_rva + 8 * (initializers.len() as u32 + 1);

    // Start-up: _initterm(first, last).
    let _startup = asm.function();
    asm.enter();
    asm.lea(2, last);
    asm.lea(1, first);
    asm.call(initterm);
    asm.leave();

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, asm.blob.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .build_file();
    Fixture {
        file,
        registrar,
        hash_registrar,
        helper,
        class_fn,
        method_fn,
        field_fn,
        named,
        hashed,
        heal,
        first,
        last,
        initializers,
    }
}

#[test]
fn the_initializer_table_is_found_from_the_call_that_walks_it() {
    let fx = fixture();
    let image = PeImage::from_file_bytes(&fx.file).expect("fixture parses");
    let tables = find_initializer_tables(&image);
    assert_eq!(tables.len(), 1, "{tables:?}");
    assert_eq!((tables[0].first, tables[0].last), (fx.first, fx.last));
    assert_eq!(tables[0].initializers, fx.initializers);
}

#[test]
fn every_registered_function_is_recovered_with_its_name() {
    let fx = fixture();
    let image = PeImage::from_file_bytes(&fx.file).expect("fixture parses");
    let calls = initializer_calls(&image, &find_initializer_tables(&image));
    let regs = registrars(&calls, 4);
    let by_name = regs
        .iter()
        .find(|r| r.callee == fx.registrar)
        .expect("the registrar is found");
    assert_eq!((by_name.name_arg, by_name.target_arg), (0, 1));
    assert_eq!(by_name.name_kind, NameKind::Text);
    assert_eq!(by_name.calls, fx.named.len());
    assert_eq!(by_name.disagreeing, 0);

    let by_hash = regs
        .iter()
        .find(|r| r.callee == fx.hash_registrar)
        .expect("the hash registrar is found");
    assert_eq!(by_hash.name_kind, NameKind::Hash);

    let found = registered_functions(&image, &calls, &regs);
    let mut named: Vec<(String, u32)> = found
        .iter()
        .filter(|f| f.grade == "registry_name")
        .map(|f| (f.name.clone().unwrap(), f.target))
        .collect();
    named.sort();
    let mut want = fx.named.clone();
    want.sort();
    assert_eq!(
        named, want,
        "every name with its function, and nothing else"
    );

    let mut hashed: Vec<(u64, u32)> = found
        .iter()
        .filter(|f| f.grade == "registry_hash")
        .map(|f| (f.name_hash.unwrap(), f.target))
        .collect();
    hashed.sort();
    let mut want = fx.hashed.clone();
    want.sort();
    assert_eq!(hashed, want);
}

#[test]
fn a_function_called_with_mixed_arguments_is_not_a_registrar() {
    let fx = fixture();
    let image = PeImage::from_file_bytes(&fx.file).expect("fixture parses");
    let calls = initializer_calls(&image, &find_initializer_tables(&image));
    let helper_calls = calls.iter().filter(|c| c.callee == fx.helper).count();
    assert_eq!(helper_calls, 4);
    let regs = registrars(&calls, 2);
    assert!(regs.iter().all(|r| r.callee != fx.helper), "{regs:?}");
    // A registrar is not accepted on the strength of a few calls.
    assert!(registrars(&calls, 100).is_empty());
}

#[test]
fn builder_chains_give_fields_their_owner() {
    let fx = fixture();
    let image = PeImage::from_file_bytes(&fx.file).expect("fixture parses");
    let builder = *fx.initializers.last().unwrap();
    let calls = evaluate_initializer(&image, builder);
    assert_eq!(calls.len(), 3);
    assert!(!calls[0].chained && calls[1].chained && calls[2].chained);

    let chains = builder_chains(&image, &calls);
    assert_eq!(chains.len(), 1);
    let chain = &chains[0];
    assert_eq!(chain.owner, "Player");
    assert_eq!(chain.head, fx.class_fn);
    assert_eq!(chain.members.len(), 2);
    assert_eq!(chain.members[0].callee, fx.method_fn);
    assert_eq!(chain.members[0].name, "heal");
    assert_eq!(chain.members[0].value, ArgValue::Code(fx.heal));
    assert_eq!(chain.members[1].callee, fx.field_fn);
    assert_eq!(chain.members[1].name, "health");
    assert_eq!(chain.members[1].value, ArgValue::Imm(0x280));
}

#[test]
fn a_saved_result_from_an_older_call_does_not_chain() {
    // Registration calls one after another in one initializer return values too, but
    // only rcx = the *previous* call's result makes a chain.
    let fx = fixture();
    let image = PeImage::from_file_bytes(&fx.file).expect("fixture parses");
    let calls = initializer_calls(&image, &find_initializer_tables(&image));
    assert!(calls
        .iter()
        .filter(|c| c.callee == fx.registrar || c.callee == fx.helper)
        .all(|c| !c.chained));
}

#[test]
fn the_registries_command_reports_the_same_pairs() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("fixture.exe");
    let out = dir.path().join("registries.json");
    std::fs::write(&exe, &fx.file).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(["registries", "--min-callers", "4", "--exe"])
        .arg(&exe)
        .arg("--out")
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(report["schema"], "sledgehammer.registries/1");
    assert_eq!(report["initializer_tables"], 1);
    let mut named: Vec<(String, u32)> = report["functions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["grade"] == "registry_name")
        .map(|f| {
            (
                f["name"].as_str().unwrap().to_owned(),
                u32::try_from(f["target"].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    named.sort();
    let mut want = fx.named.clone();
    want.sort();
    assert_eq!(named, want);
    assert!(!report["builder_chains"].as_array().unwrap().is_empty());
}

#[test]
fn tail_call_initializers_and_builder_chains_flow_into_catalog_and_module_index() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let image_base = sledgehammer_scan::testing::DEFAULT_IMAGE_BASE;

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut names = Vec::new();
    let mut at = 0;
    for i in 0..10 {
        let name = format!("TailCmd{i}");
        names.push((name.clone(), rdata.put_cstr(at, &name)));
        at += 32;
    }

    let mut asm = Asm::new(Blob::code(text_rva, 0x4000));
    let leaf = |asm: &mut Asm| {
        let f = asm.function();
        asm.bytes(&[0xC3]);
        f
    };
    let initterm = leaf(&mut asm);
    let registrar = leaf(&mut asm);
    let targets: Vec<u32> = (0..names.len()).map(|_| leaf(&mut asm)).collect();

    // Emit MSVC `/O2` tail-call initializers (`lea rcx, name; lea rdx, target; jmp registrar`).
    let mut initializers = Vec::new();
    for ((_, name_rva), target) in names.iter().zip(&targets) {
        let f = asm.function();
        asm.lea(1, *name_rva);
        asm.lea(2, *target);
        let next = i64::from(asm.here()) + 5;
        let disp = (i64::from(registrar) - next) as i32;
        asm.bytes(&[0xE9]);
        asm.bytes(&disp.to_le_bytes());
        initializers.push(f);
    }

    let mut data = Blob::data(data_rva, 0x1000);
    data.put_u64(0, 0);
    for (i, f) in initializers.iter().enumerate() {
        data.put_u64(8 + 8 * i, image_base + u64::from(*f));
    }
    let first = data_rva;
    let last = data_rva + 8 * (initializers.len() as u32 + 1);

    let _startup = asm.function();
    asm.enter();
    asm.lea(2, last);
    asm.lea(1, first);
    asm.call(initterm);
    asm.leave();

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, asm.blob.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .build_file();

    let image = PeImage::from_file_bytes(&file).expect("tail-call fixture parses");
    let calls = initializer_calls(&image, &find_initializer_tables(&image));
    assert_eq!(calls.len(), names.len());
    let regs = registrars(&calls, 8);
    assert_eq!(regs.len(), 1);
    assert_eq!(regs[0].callee, registrar);

    // `catalog::harvest` and `ModuleIndex::decode` pick up the tail-call registrations
    // automatically, and `fixture()`'s builder-chain method `Player::heal` is also surfaced.
    let cat = sledgehammer_discover::catalog::harvest(&image);
    assert!(cat.counts().functions_named_by_registries >= names.len());
    let index = sledgehammer_discover::module_index::ModuleIndex::decode(&file).unwrap();
    for ((name, _), target) in names.iter().zip(&targets) {
        let hits = index.search(name);
        assert!(
            hits.iter().any(|h| h.rva.0 == *target),
            "missing tail-call registration {name} -> 0x{target:X}"
        );
    }

    let fx = fixture();
    let fx_index = sledgehammer_discover::module_index::ModuleIndex::decode(&fx.file).unwrap();
    assert!(
        fx_index
            .search("Player::heal")
            .iter()
            .any(|h| h.rva.0 == fx.heal),
        "builder chain method Player::heal should flow into ModuleIndex"
    );
    assert!(
        fx_index
            .search("Console.Command0")
            .iter()
            .any(|h| h.rva.0 == fx.named[0].1),
        "initializer registrar function should flow into ModuleIndex"
    );
}
