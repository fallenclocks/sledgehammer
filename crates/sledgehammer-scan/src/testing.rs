// Ported from fable-ext: crates/fablex-addrlib/src/testing.rs @ f52db8f
//! Synthetic PE32+ fixture builder for tests and dry runs (feature `test-support`).
//!
//! Produces tiny, valid x64 PE images from hand-placed bytes, so the resolver and
//! regeneration job can be tested without any game binary. Section `i` is always
//! mapped at RVA `0x1000 + i * 0x10000`, so tests can compute RIP-relative
//! displacements and vtable pointers before building.

use crate::anchor::AnchorTable;
use crate::pe::PeImage;

const FILE_ALIGN: usize = 0x200;
const HEADERS_SIZE: usize = 0x400;
const E_LFANEW: usize = 0x80;
const OPTIONAL_HEADER_SIZE: usize = 0xF0;

/// Distance between consecutive section RVAs. Sections must be at most this large.
pub const SECTION_STRIDE: u32 = 0x10000;

/// Default preferred image base, matching typical x64 game executables.
pub const DEFAULT_IMAGE_BASE: u64 = 0x1_4000_0000;

/// Section characteristics for code (`CNT_CODE | MEM_EXECUTE | MEM_READ`).
pub const SCN_CODE: u32 = 0x6000_0020;
/// Section characteristics for read-only data (`CNT_INITIALIZED_DATA | MEM_READ`).
pub const SCN_RDATA: u32 = 0x4000_0040;
/// Section characteristics for writable data (`... | MEM_WRITE`).
pub const SCN_DATA: u32 = 0xC000_0040;

/// Returns the RVA section `index` will be mapped at.
#[must_use]
pub const fn section_rva(index: usize) -> u32 {
    0x1000 + index as u32 * SECTION_STRIDE
}

#[derive(Debug, Clone)]
struct Section {
    name: String,
    characteristics: u32,
    data: Vec<u8>,
}

/// Builder for a synthetic PE32+ image.
#[derive(Debug, Clone)]
pub struct PeBuilder {
    image_base: u64,
    sections: Vec<Section>,
    data_dirs: [(u32, u32); 16],
}

impl Default for PeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

fn align(value: usize, to: usize) -> usize {
    value.div_ceil(to) * to
}

impl PeBuilder {
    /// Creates an empty builder with [`DEFAULT_IMAGE_BASE`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            image_base: DEFAULT_IMAGE_BASE,
            sections: Vec::new(),
            data_dirs: [(0, 0); 16],
        }
    }

    /// Sets data directory `index` (for example 3, the exception table) to `rva`/`size`.
    #[must_use]
    pub const fn data_directory(mut self, index: usize, rva: u32, size: u32) -> Self {
        self.data_dirs[index] = (rva, size);
        self
    }

    /// Overrides the preferred image base.
    #[must_use]
    pub const fn image_base(mut self, base: u64) -> Self {
        self.image_base = base;
        self
    }

    /// Appends a section. Panics if `data` exceeds [`SECTION_STRIDE`] or the name is
    /// longer than 8 bytes (fixture misuse).
    #[must_use]
    pub fn section(mut self, name: &str, characteristics: u32, data: Vec<u8>) -> Self {
        assert!(name.len() <= 8, "section name too long");
        assert!(
            data.len() <= SECTION_STRIDE as usize,
            "fixture section too large"
        );
        assert!(
            self.sections.len() < 6,
            "fixture supports at most 6 sections"
        );
        self.sections.push(Section {
            name: name.to_owned(),
            characteristics,
            data,
        });
        self
    }

    fn size_of_image(&self) -> u32 {
        section_rva(self.sections.len())
    }

    fn write_headers(&self, out: &mut [u8], raw_offsets: &[usize]) {
        let put16 =
            |out: &mut [u8], at: usize, v: u16| out[at..at + 2].copy_from_slice(&v.to_le_bytes());
        let put32 =
            |out: &mut [u8], at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put16(out, 0, 0x5A4D);
        put32(out, 0x3C, E_LFANEW as u32);
        put32(out, E_LFANEW, 0x0000_4550);
        let fh = E_LFANEW + 4;
        put16(out, fh, 0x8664);
        put16(out, fh + 2, self.sections.len() as u16);
        put16(out, fh + 16, OPTIONAL_HEADER_SIZE as u16);
        put16(out, fh + 18, 0x0022);
        let oh = fh + 20;
        put16(out, oh, 0x020B);
        out[oh + 24..oh + 32].copy_from_slice(&self.image_base.to_le_bytes());
        put32(out, oh + 32, SECTION_STRIDE);
        put32(out, oh + 36, FILE_ALIGN as u32);
        put32(out, oh + 56, self.size_of_image());
        put32(out, oh + 60, HEADERS_SIZE as u32);
        put32(out, oh + 108, 16);
        for (i, (rva, size)) in self.data_dirs.iter().enumerate() {
            put32(out, oh + 112 + i * 8, *rva);
            put32(out, oh + 116 + i * 8, *size);
        }
        let table = oh + OPTIONAL_HEADER_SIZE;
        for (i, s) in self.sections.iter().enumerate() {
            let at = table + i * 40;
            out[at..at + s.name.len()].copy_from_slice(s.name.as_bytes());
            put32(out, at + 8, s.data.len() as u32);
            put32(out, at + 12, section_rva(i));
            put32(out, at + 16, align(s.data.len(), FILE_ALIGN) as u32);
            put32(out, at + 20, raw_offsets[i] as u32);
            put32(out, at + 36, s.characteristics);
        }
    }

    /// Builds the on-disk file layout.
    #[must_use]
    pub fn build_file(&self) -> Vec<u8> {
        let mut raw_offsets = Vec::new();
        let mut cursor = HEADERS_SIZE;
        for s in &self.sections {
            raw_offsets.push(cursor);
            cursor += align(s.data.len(), FILE_ALIGN);
        }
        let mut out = vec![0u8; cursor];
        self.write_headers(&mut out, &raw_offsets);
        for (s, &off) in self.sections.iter().zip(&raw_offsets) {
            out[off..off + s.data.len()].copy_from_slice(&s.data);
        }
        out
    }

    /// Builds the loader-mapped layout (sections at their RVAs).
    #[must_use]
    pub fn build_mapped(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.size_of_image() as usize];
        let mut raw_offsets = Vec::new();
        let mut cursor = HEADERS_SIZE;
        for s in &self.sections {
            raw_offsets.push(cursor);
            cursor += align(s.data.len(), FILE_ALIGN);
        }
        self.write_headers(&mut out, &raw_offsets);
        for (i, s) in self.sections.iter().enumerate() {
            let at = section_rva(i) as usize;
            out[at..at + s.data.len()].copy_from_slice(&s.data);
        }
        out
    }
}

/// Byte buffer helper for laying out fixture sections.
#[derive(Debug, Clone)]
pub struct Blob {
    /// RVA of byte 0 of this blob once mapped.
    pub rva: u32,
    /// Contents.
    pub bytes: Vec<u8>,
}

impl Blob {
    /// Creates a blob of `len` filler bytes (`0xCC`, int3, for code) at `rva`.
    #[must_use]
    pub fn code(rva: u32, len: usize) -> Self {
        Self {
            rva,
            bytes: vec![0xCC; len],
        }
    }

    /// Creates a zero-filled blob of `len` bytes at `rva`.
    #[must_use]
    pub fn data(rva: u32, len: usize) -> Self {
        Self {
            rva,
            bytes: vec![0; len],
        }
    }

    /// Writes `bytes` at offset `at` and returns the RVA written to.
    pub fn put(&mut self, at: usize, bytes: &[u8]) -> u32 {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
        self.rva + at as u32
    }

    /// Writes a little-endian `u32` at offset `at`.
    pub fn put_u32(&mut self, at: usize, v: u32) {
        self.put(at, &v.to_le_bytes());
    }

    /// Writes a little-endian `u64` at offset `at`.
    pub fn put_u64(&mut self, at: usize, v: u64) {
        self.put(at, &v.to_le_bytes());
    }

    /// Encodes `lea rcx, [rip+disp32]` at offset `at` pointing to `target_rva`.
    pub fn put_lea_rcx(&mut self, at: usize, target_rva: u32) -> u32 {
        let insn = self.rva + at as u32;
        let disp = i64::from(target_rva) - (i64::from(insn) + 7);
        let mut b = vec![0x48, 0x8D, 0x0D];
        b.extend_from_slice(&(disp as i32).to_le_bytes());
        self.put(at, &b)
    }

    /// Encodes `call rel32` at offset `at` targeting `target_rva`.
    pub fn put_call(&mut self, at: usize, target_rva: u32) -> u32 {
        let insn = self.rva + at as u32;
        let disp = i64::from(target_rva) - (i64::from(insn) + 5);
        let mut b = vec![0xE8];
        b.extend_from_slice(&(disp as i32).to_le_bytes());
        self.put(at, &b)
    }

    /// Encodes `mov rax, [rip+disp32]` at offset `at` reading `target_rva`.
    pub fn put_mov_rax_rip(&mut self, at: usize, target_rva: u32) -> u32 {
        let insn = self.rva + at as u32;
        let disp = i64::from(target_rva) - (i64::from(insn) + 7);
        let mut b = vec![0x48, 0x8B, 0x05];
        b.extend_from_slice(&(disp as i32).to_le_bytes());
        self.put(at, &b)
    }

    /// Writes a NUL-terminated string at offset `at`.
    pub fn put_cstr(&mut self, at: usize, s: &str) -> u32 {
        let rva = self.put(at, s.as_bytes());
        self.bytes[at + s.len()] = 0;
        rva
    }

    /// Writes an MSVC x64 RTTI type descriptor + complete object locator + vtable
    /// for `type_name` with the given method RVAs. Returns the vtable RVA.
    ///
    /// Uses `at..at + 0x80 + 8 * methods.len()` of this blob.
    pub fn put_rtti_vtable(
        &mut self,
        at: usize,
        image_base: u64,
        type_name: &str,
        methods: &[u32],
    ) -> u32 {
        // TypeDescriptor at `at`: pVFTable(8), spare(8), name.
        let td = self.rva + at as u32;
        self.put_u64(at, 0);
        self.put_u64(at + 8, 0);
        self.put_cstr(at + 16, type_name);
        // CompleteObjectLocator at at+0x40 (4-aligned).
        let col_at = at + 0x40;
        let col = self.rva + col_at as u32;
        self.put_u32(col_at, 1);
        self.put_u32(col_at + 4, 0);
        self.put_u32(col_at + 8, 0);
        self.put_u32(col_at + 12, td);
        self.put_u32(col_at + 16, 0);
        self.put_u32(col_at + 20, col);
        // Meta pointer then vtable at at+0x60 (8-aligned).
        let meta_at = at + 0x60;
        self.put_u64(meta_at, image_base + u64::from(col));
        for (i, &m) in methods.iter().enumerate() {
            self.put_u64(meta_at + 8 + i * 8, image_base + u64::from(m));
        }
        self.rva + meta_at as u32 + 8
    }
}

/// Code bytes of the sample `player.apply_damage` function prologue.
pub const SAMPLE_APPLY_DAMAGE: &[u8] = &[
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xFA,
];

/// One variant of the synthetic sample game, with the RVAs a correct resolver must
/// produce for each sample anchor.
#[derive(Debug, Clone)]
pub struct SampleGame {
    /// The image builder (call [`PeBuilder::build_file`] or [`PeBuilder::build_mapped`]).
    pub builder: PeBuilder,
    /// Expected RVA per sample anchor.
    pub expected: Vec<(&'static str, u32)>,
}

/// Builds a synthetic "game" whose code is shifted by `shift` bytes, simulating a
/// patch that moves every function. `drop_damage_string` removes the
/// `ApplyDamage` string, simulating a patch that breaks one signature. With
/// `break_spawn` the `world.spawn_item` pattern is duplicated, so it turns ambiguous.
#[must_use]
pub fn sample_game(shift: usize, drop_damage_string: bool, break_spawn: bool) -> SampleGame {
    let mut text = Blob::code(section_rva(0), 0x3000);
    let mut rdata = Blob::data(section_rva(1), 0x1000);
    let data = Blob::data(section_rva(2), 0x200);

    // player.apply_damage: unique prologue, references "ApplyDamage" 0x20 bytes in.
    let apply_damage = text.put(0x100 + shift, SAMPLE_APPLY_DAMAGE);
    if !drop_damage_string {
        let s = rdata.put_cstr(0x10, "ApplyDamage");
        text.put_lea_rcx(0x120 + shift, s);
    }

    // player.get_health: reached through a call site `40 53 48 83 EC 20 E8 rel32`.
    let get_health = text.put(0x800 + shift, &[0x8B, 0x81, 0x30, 0x01, 0x00, 0x00, 0xC3]);
    text.put(0x400 + shift, &[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20]);
    text.put_call(0x406 + shift, get_health);

    // world.player_singleton: a global read via `48 83 EC 28 48 8B 05 disp32`.
    let singleton = data.rva + 0x40;
    text.put(0x500 + shift, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_mov_rax_rip(0x504 + shift, singleton);

    // world.spawn_item: unique byte pattern unless `break_spawn`.
    let spawn = text.put(
        0xA00 + shift,
        &[0x48, 0x8B, 0xC4, 0x55, 0x41, 0x56, 0x41, 0x57],
    );
    if break_spawn {
        text.put(
            0xC00 + shift,
            &[0x48, 0x8B, 0xC4, 0x55, 0x41, 0x56, 0x41, 0x57],
        );
    }

    // player.on_hit: slot 1 of PlayerCharacter's primary vtable.
    let on_hit = text.put(0x900 + shift, &[0x48, 0x83, 0xEC, 0x48, 0xC3]);
    rdata.put_rtti_vtable(
        0x100,
        DEFAULT_IMAGE_BASE,
        ".?AVPlayerCharacter@@",
        &[apply_damage, on_hit],
    );

    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes);
    SampleGame {
        builder,
        expected: vec![
            ("player.apply_damage", apply_damage),
            ("player.get_health", get_health),
            ("player.on_hit", on_hit),
            ("world.player_singleton", singleton),
            ("world.spawn_item", spawn),
        ],
    }
}

/// The anchor table that describes [`sample_game`], with no known builds.
#[must_use]
pub fn sample_table() -> AnchorTable {
    let table: AnchorTable = serde_json::from_str(SAMPLE_TABLE_JSON).expect("sample table parses");
    table
}

/// [`sample_table`] as JSON text, for tests that edit it before parsing.
#[must_use]
pub const fn sample_table_json() -> &'static str {
    SAMPLE_TABLE_JSON
}

const SAMPLE_TABLE_JSON: &str = r#"{
  "revision": 1,
  "builds": {},
  "anchors": {
    "player.apply_damage": {
      "kind": "function",
      "signatures": [
        { "kind": "string_ref", "string": "ApplyDamage", "offset": -32 },
        { "kind": "pattern", "pattern": "48 89 5C 24 ?? 57 48 83 EC 20 8B FA" }
      ]
    },
    "player.get_health": {
      "kind": "function",
      "signatures": [
        { "kind": "pattern", "pattern": "40 53 48 83 EC 20 E8", "offset": 6, "rip": { "disp_at": 1, "insn_len": 5 } }
      ]
    },
    "player.on_hit": {
      "kind": "function",
      "signatures": [
        { "kind": "vtable_slot", "type_name": ".?AVPlayerCharacter@@", "slot": 1 }
      ]
    },
    "world.player_singleton": {
      "kind": "data",
      "signatures": [
        { "kind": "pattern", "pattern": "48 83 EC 28 48 8B 05", "offset": 4, "rip": { "disp_at": 3, "insn_len": 7 } }
      ]
    },
    "world.spawn_item": {
      "kind": "function",
      "signatures": [
        { "kind": "pattern", "pattern": "48 8B C4 55 41 56 41 57" }
      ]
    }
  }
}
"#;

/// Two builds of a synthetic game that differ the way a real patch does, for testing
/// patch-day repair.
#[derive(Debug, Clone)]
pub struct PatchPair {
    /// The old build's EXE file bytes.
    pub old: Vec<u8>,
    /// The new build's EXE file bytes.
    pub new: Vec<u8>,
    /// The anchor table (definitions only, no builds) written against the old build.
    pub table: AnchorTable,
    /// Old RVA of each anchor.
    pub old_rvas: Vec<(&'static str, u32)>,
    /// True RVA of each anchor on the new build.
    pub new_rvas: Vec<(&'static str, u32)>,
}

/// Deterministic byte generator for fixtures.
struct Lcg(u64);

impl Lcg {
    fn byte(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let b = (self.0 >> 33) as u8;
        // Keep 0xCC (the int3 filler) and 0x00 out of bodies so function edges stay clear.
        if b == 0xCC || b == 0 {
            0x90
        } else {
            b
        }
    }
}

/// One function of the pair fixture.
#[derive(Clone)]
struct FnSpec {
    name: &'static str,
    body: Vec<u8>,
    /// `lea rcx, [rip+string]` at this body offset.
    lea: Option<(usize, String)>,
    /// `mov rax, [rip+global]` at this body offset.
    mov: Option<usize>,
}

const PAIR_BODY: usize = 0x90;

/// Random but real code, so that it can be decoded: `mov r8, imm8` (two bytes each), with
/// a `ret` at the end. An odd offset is always an `imm8`.
fn random_body(seed: u64) -> Vec<u8> {
    let mut rng = Lcg(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut body: Vec<u8> = (0..PAIR_BODY / 2)
        .flat_map(|_| [0xB0 | (rng.byte() & 7), rng.byte()])
        .collect();
    body[PAIR_BODY - 2] = 0x90;
    body[PAIR_BODY - 1] = 0xC3;
    body
}

/// Lays out `fns` in order with `.pdata`, strings in `.rdata` and the global in
/// `.data` at `global_at`. Returns the file and each function's RVA.
fn build_pair_image(fns: &[FnSpec], global_at: usize) -> (Vec<u8>, BTreeMapLite, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);
    let mut text = Blob::code(text_rva, 0x8000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let data = Blob::data(data_rva, 0x200);
    let global = data_rva + global_at as u32;
    // Plain unwind info shared by every function.
    rdata.put(0x1F00, &[0x01, 0x04, 0x00, 0x00]);
    let mut str_at = 0x10;
    let mut at = 0x100;
    let mut rvas = Vec::new();
    let mut pdata_entries = Vec::new();
    for f in fns {
        let rva = text.put(at, &f.body);
        if let Some((off, s)) = &f.lea {
            let srva = rdata.put_cstr(str_at, s);
            str_at += (s.len() + 16) & !15;
            text.put_lea_rcx(at + off, srva);
            text.put(at + off + 7, &[0x90]);
        }
        if let Some(off) = f.mov {
            text.put_mov_rax_rip(at + off, global);
            text.put(at + off + 7, &[0x90]);
        }
        rvas.push((f.name, rva));
        pdata_entries.push((rva, rva + f.body.len() as u32));
        at += (f.body.len() + 0x20) & !15;
    }
    let mut pdata = Blob::data(pdata_rva, pdata_entries.len() * 12);
    for (i, (b, e)) in pdata_entries.iter().enumerate() {
        pdata.put_u32(i * 12, *b);
        pdata.put_u32(i * 12 + 4, *e);
        pdata.put_u32(i * 12 + 8, rdata_rva + 0x1F00);
    }
    let size = (pdata_entries.len() * 12) as u32;
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, size)
        .build_file();
    (file, rvas, global)
}

type BTreeMapLite = Vec<(&'static str, u32)>;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Builds the [`PatchPair`] fixture. On the new build, compared with the old one:
///
/// * every function moved and the order changed, and a new function was added;
/// * `game.alpha`: its anchor string was reworded (its `string_ref` breaks);
/// * `game.beta`: two bytes of its body changed (its start pattern breaks);
/// * `game.gamma`: unchanged body (its pattern still works: moved);
/// * `game.delta`: an identical copy was added (its pattern turns ambiguous, and
///   repair cannot tell the copies apart);
/// * `game.global` (data): the instruction before the `mov` that reads it changed,
///   and the global itself moved;
/// * `game.zeta`: four bytes were added before its string `lea`, so the distance its
///   `string_ref` stores ends four bytes into the function. The resolver corrects it from
///   the exception directory.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn patch_pair() -> PatchPair {
    let mut fillers: Vec<FnSpec> = Vec::new();
    const NAMES: [&str; 24] = [
        "f00", "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09", "f10", "f11", "f12",
        "f13", "f14", "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23",
    ];
    for (i, name) in NAMES.iter().enumerate() {
        fillers.push(FnSpec {
            name,
            body: random_body(100 + i as u64),
            lea: (i % 2 == 0).then(|| (0x2C, format!("Filler routine number {i}"))),
            mov: None,
        });
    }
    let spec = |name: &'static str, seed: u64, lea: Option<&str>, mov: Option<usize>| FnSpec {
        name,
        body: random_body(seed),
        lea: lea.map(|s| (0x2C, s.to_owned())),
        mov,
    };
    let alpha = spec("game.alpha", 1, Some("AlphaRoutine v1"), None);
    let beta = spec("game.beta", 2, None, None);
    let gamma = spec("game.gamma", 3, None, None);
    let delta = spec("game.delta", 4, None, None);
    let epsilon = spec("epsilon", 5, None, Some(0x50));
    let zeta = spec("game.zeta", 6, Some("ZetaHandler: begin"), None);

    let mut old_fns = fillers.clone();
    for (k, f) in [&alpha, &beta, &gamma, &delta, &epsilon, &zeta]
        .into_iter()
        .enumerate()
    {
        old_fns.insert(3 + k * 4, f.clone());
    }
    let (old, old_layout, old_global) = build_pair_image(&old_fns, 0x40);

    // The new build.
    let mut alpha2 = alpha.clone();
    alpha2.lea = Some((0x2C, "AlphaRoutine v2".to_owned()));
    let mut beta2 = beta.clone();
    beta2.body[3] ^= 0x11;
    beta2.body[0x41] ^= 0x22;
    let mut delta_copy = delta.clone();
    delta_copy.name = "delta_copy";
    let mut epsilon2 = epsilon.clone();
    for at in [0x4D, 0x4F] {
        epsilon2.body[at] ^= 0x5A;
    }
    let mut zeta2 = zeta.clone();
    let mut grown = vec![0x40, 0x55, 0x41, 0x56];
    grown.extend_from_slice(&zeta.body);
    zeta2.body = grown;
    zeta2.lea = Some((0x2C + 4, "ZetaHandler: begin".to_owned()));
    let added = FnSpec {
        name: "added",
        body: random_body(999),
        lea: None,
        mov: None,
    };
    let mut new_fns = vec![added];
    let mut rest = fillers;
    rest.rotate_left(5);
    for (k, f) in [&zeta2, &epsilon2, &delta, &gamma, &beta2, &alpha2]
        .into_iter()
        .enumerate()
    {
        rest.insert(2 + k * 3, f.clone());
    }
    rest.insert(20, delta_copy);
    new_fns.extend(rest);
    let (new, new_layout, new_global) = build_pair_image(&new_fns, 0x50);

    let rva_of = |layout: &BTreeMapLite, name: &str| {
        layout
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, r)| *r)
    };
    let ids = [
        "game.alpha",
        "game.beta",
        "game.delta",
        "game.gamma",
        "game.zeta",
    ];
    let mut old_rvas: Vec<(&'static str, u32)> =
        ids.iter().map(|n| (*n, rva_of(&old_layout, n))).collect();
    old_rvas.push(("game.global", old_global));
    let mut new_rvas: Vec<(&'static str, u32)> =
        ids.iter().map(|n| (*n, rva_of(&new_layout, n))).collect();
    new_rvas.push(("game.global", new_global));

    let eps = &epsilon.body;
    let table_json = format!(
        r#"{{
  "revision": 1,
  "builds": {{}},
  "anchors": {{
    "game.alpha": {{ "kind": "function",
      "signatures": [ {{ "kind": "string_ref", "string": "AlphaRoutine v1", "offset": -44 }} ] }},
    "game.beta": {{ "kind": "function",
      "signatures": [ {{ "kind": "pattern", "pattern": "{beta}" }} ] }},
    "game.delta": {{ "kind": "function",
      "signatures": [ {{ "kind": "pattern", "pattern": "{delta}" }} ] }},
    "game.gamma": {{ "kind": "function",
      "signatures": [ {{ "kind": "pattern", "pattern": "{gamma}" }} ] }},
    "game.global": {{ "kind": "data",
      "signatures": [ {{ "kind": "pattern", "pattern": "{eps_pre} 48 8B 05", "offset": 4, "rip": {{ "disp_at": 3, "insn_len": 7 }} }} ] }},
    "game.zeta": {{ "kind": "function",
      "signatures": [ {{ "kind": "string_ref", "string": "ZetaHandler: begin", "offset": -44 }} ] }}
  }}
}}
"#,
        beta = hex(&beta.body[..16]),
        delta = hex(&delta.body[..16]),
        gamma = hex(&gamma.body[..16]),
        eps_pre = hex(&eps[0x4C..0x50]),
    );
    let table: AnchorTable = serde_json::from_str(&table_json).expect("pair table parses");
    PatchPair {
        old,
        new,
        table,
        old_rvas,
        new_rvas,
    }
}

/// Functions in [`call_graph_game`].
pub const CALL_GRAPH_FUNCTIONS: usize = 12;

/// A small game for call-graph and naming tests.
#[derive(Debug, Clone)]
pub struct CallGraphGame {
    /// The EXE file.
    pub file: Vec<u8>,
    /// The same image as the Windows loader maps it (sections at their RVAs), loaded at
    /// [`DEFAULT_IMAGE_BASE`].
    pub mapped: Vec<u8>,
    /// Function RVAs F0..F11.
    pub f: Vec<u32>,
    /// The global F8 and F10 share.
    pub global: u32,
}

/// F0..F7 are named by a pointer table. F8 calls F0, loads a string and writes a
/// global. F9 calls F8. F10 reads the same global. F11 is slot 0 of `game::Actor`.
#[must_use]
pub fn call_graph_game() -> CallGraphGame {
    let mut text = Blob::code(section_rva(0), 0x2000);
    let mut rdata = Blob::data(section_rva(1), 0x2000);
    let data = Blob::data(section_rva(2), 0x100);
    let global = data.rva + 0x40;
    let f: Vec<u32> = (0..CALL_GRAPH_FUNCTIONS)
        .map(|i| text.rva + 0x100 * (i as u32 + 1))
        .collect();
    for i in 0..CALL_GRAPH_FUNCTIONS {
        // `mov eax, 0x5A00 + i` gives every body a unique byte pattern.
        let tag = 0x5A00 + i as u32;
        let mut mov = vec![0xB8];
        mov.extend_from_slice(&tag.to_le_bytes());
        text.put(0x100 * (i + 1) + 0x60, &mov);
        text.put(0x100 * (i + 1) + 0x70, &[0xC3]);
    }
    // Pointer table naming F0..F7.
    for (i, &func) in f.iter().take(8).enumerate() {
        let name = rdata.put_cstr(0x20 * i, &format!("NATIVE_{i}"));
        rdata.put_u64(0x400 + 16 * i, DEFAULT_IMAGE_BASE + u64::from(name));
        rdata.put_u64(0x408 + 16 * i, DEFAULT_IMAGE_BASE + u64::from(func));
    }
    let msg = rdata.put_cstr(0x300, "spawn failed: %s");
    // F8
    text.put_lea_rcx(0x900, msg);
    text.put_call(0x907, f[0]);
    text.put_mov_rax_rip(0x90C, global);
    // F9
    text.put_call(0xA00, f[8]);
    // F10
    text.put_mov_rax_rip(0xB00, global);
    // F11 in a vtable.
    rdata.put_rtti_vtable(0x800, DEFAULT_IMAGE_BASE, ".?AVActor@game@@", &[f[11]]);
    // Unwind info and the exception directory.
    rdata.put(0x1F00, &[0x01, 0x04, 0x00, 0x00]);
    let pdata_rva = section_rva(3);
    let mut pdata = Blob::data(pdata_rva, CALL_GRAPH_FUNCTIONS * 12);
    for (i, &b) in f.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, b + 0x71);
        pdata.put_u32(i * 12 + 8, rdata.rva + 0x1F00);
    }
    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (CALL_GRAPH_FUNCTIONS * 12) as u32);
    CallGraphGame {
        file: builder.build_file(),
        mapped: builder.build_mapped(),
        f,
        global,
    }
}

/// Functions of one source file of [`source_files_game`].
pub const FUNCTIONS_PER_FILE: usize = 12;

/// The image of [`source_files_game`] and where everything in it is.
#[derive(Debug, Clone)]
pub struct SourceFilesGame {
    /// On-disk image bytes.
    pub file: Vec<u8>,
    /// RVA of every function. Each [`FUNCTIONS_PER_FILE`] of them are one source file.
    pub f: Vec<u32>,
}

/// How [`source_files_game`] is laid out.
#[derive(Debug, Clone, Copy)]
pub struct SourceFiles {
    /// Source files, 100 at most. The functions of the last one are exception handlers.
    pub files: usize,
    /// First four bytes of the linker's record: zeros, or the letters of a kind of linking
    /// in the order in which they stand in the file.
    pub linked: [u8; 4],
    /// Whether the linker left its stamp in front of the headers.
    pub stamp: bool,
    /// Whether the functions stand file by file, or were moved to other places.
    pub in_order: bool,
    /// A file with a class: its functions 1 to 4 fill the class table, and its first function
    /// installs the table. So does the first function of the next file, as the constructor of
    /// a child class would.
    pub class_in: Option<usize>,
    /// Whether each file was made of two before it was compiled. The second begins in the
    /// middle and leaves its path there, `src\other n.cpp`.
    pub joined: bool,
}

impl Default for SourceFiles {
    fn default() -> Self {
        Self {
            files: 100,
            linked: [0; 4],
            stamp: true,
            in_order: true,
            class_in: None,
            joined: false,
        }
    }
}

/// A game laid out as Microsoft's linker does it: code, texts, variables and unwind records
/// in the same order of source files, and in no order inside a file.
///
/// Function `i` uses the text `text i`, one of three variables of its file, and reads
/// `[rcx + 0x10]`. All but the first of a file call the one before them. The first text of
/// each file is the path of the file, `src\file n.cpp`.
#[must_use]
pub fn source_files_game(layout: SourceFiles) -> SourceFilesGame {
    let count = layout.files * FUNCTIONS_PER_FILE;
    // Where the linker put a function, and where it put what the function uses.
    let function_place = |i: usize| if layout.in_order { i } else { i * 779 % count };
    let place = |i: usize| i - i % FUNCTIONS_PER_FILE + (i * 5 + 7) % FUNCTIONS_PER_FILE;
    let mut text = Blob::code(section_rva(0), count * 0x24);
    let mut rdata = Blob::data(section_rva(1), count * 0x18 + 0x100);
    let class_table = count * 0x18 + 0xC0;
    let data = Blob::data(section_rva(2), layout.files * 24);
    let mut pdata = Blob::data(section_rva(3), count * 12);
    let f: Vec<u32> = (0..count)
        .map(|i| text.rva + 0x24 * function_place(i) as u32)
        .collect();
    let unwind = count * 0x14;
    for i in 0..count {
        let (file, at) = (i / FUNCTIONS_PER_FILE, 0x24 * function_place(i));
        let words = if i % FUNCTIONS_PER_FILE == 0 {
            format!("src\\file {file}.cpp")
        } else if layout.joined && i % FUNCTIONS_PER_FILE == FUNCTIONS_PER_FILE / 2 {
            format!("src\\other {file}.cpp")
        } else {
            format!("text {i}")
        };
        let words = rdata.put_cstr(0x14 * place(i), &words);
        let variable = data.rva + (file * 24 + i * 2 % 3 * 8) as u32;
        // mov eax, [rcx + 0x10]
        text.put(at, &[0x8B, 0x41, 0x10]);
        let mut next = at + 3;
        let class = layout.class_in.filter(|c| (*c..c + 2).contains(&file));
        if let Some(class) = class.filter(|_| i % FUNCTIONS_PER_FILE == 0) {
            // lea rax, [rip + class table]; mov [rcx], rax
            let table = rdata.rva + class_table as u32;
            text.put(next, &[0x48, 0x8D, 0x05]);
            text.put_u32(next + 3, table - (text.rva + next as u32 + 7));
            text.put(next + 7, &[0x48, 0x89, 0x01]);
            for slot in 0..4 {
                let method = f[class * FUNCTIONS_PER_FILE + slot + 1];
                rdata.put_u64(
                    class_table + slot * 8,
                    DEFAULT_IMAGE_BASE + u64::from(method),
                );
            }
            next += 10;
        }
        text.put_lea_rcx(next, words);
        text.put_mov_rax_rip(next + 7, variable);
        if i % FUNCTIONS_PER_FILE > 0 {
            text.put_call(next + 14, f[i - 1]);
        }
        text.put(next + 19, &[0xC3]);
        let record = rdata.put(unwind + 4 * place(i), &[0x01, 0, 0, 0]);
        let row = 12 * function_place(i);
        pdata.put_u32(row, f[i]);
        pdata.put_u32(row + 4, f[i] + (next + 20 - at) as u32);
        pdata.put_u32(row + 8, record);
    }
    // The linker's record: how it linked, and its groups of sections.
    let handlers = (text.bytes.len() - 0x24 * FUNCTIONS_PER_FILE) as u32;
    let mut record = layout.linked.to_vec();
    for (start, size, name) in [
        (text.rva, handlers, &b".text$mn\0\0\0\0"[..]),
        (
            text.rva + handlers,
            text.bytes.len() as u32 - handlers,
            &b".text$x\0"[..],
        ),
        (rdata.rva, unwind as u32, &b".rdata\0\0"[..]),
        (data.rva, data.bytes.len() as u32, &b".data\0\0\0"[..]),
    ] {
        record.extend(start.to_le_bytes());
        record.extend(size.to_le_bytes());
        record.extend(name);
    }
    let directory = count * 0x18;
    let at = rdata.put(directory + 28, &record);
    rdata.put_u32(directory + 12, 13);
    rdata.put_u32(directory + 16, record.len() as u32);
    rdata.put_u32(directory + 20, at);
    // Headers, the code and then this section, each aligned in the file.
    let raw = HEADERS_SIZE + align(text.bytes.len(), FILE_ALIGN) + directory + 28;
    rdata.put_u32(directory + 24, raw as u32);
    let mut file = PeBuilder::new()
        .data_directory(3, pdata.rva, pdata.bytes.len() as u32)
        .data_directory(6, rdata.rva + directory as u32, 28)
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .build_file();
    if layout.stamp {
        file[0x70..0x74].copy_from_slice(b"Rich");
    }
    SourceFilesGame { file, f }
}

/// Loads a program file the way Windows does: every section at its address, and the
/// pointers moved to `base`. Imports stay empty.
///
/// # Panics
/// When `file` is no valid program.
#[must_use]
pub fn load(file: &[u8], base: u64) -> Vec<u8> {
    let image = PeImage::from_file_bytes(file).expect("a program file");
    let mut out = vec![0; image.size_of_image() as usize];
    let headers = image.headers();
    out[..headers.len()].copy_from_slice(headers);
    for section in image.sections() {
        let bytes = image.section_bytes(section).expect("inside the file");
        let at = section.virtual_address as usize;
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
    let word = |from: &[u8], at: usize| {
        u32::from_le_bytes(from[at..at + 4].try_into().expect("four bytes")) as usize
    };
    // The sixth data directory: blocks of a page, a size and two bytes for each pointer.
    let directory = word(headers, 0x3C) + 24 + 112 + 5 * 8;
    let (mut at, size) = (word(headers, directory), word(headers, directory + 4));
    let end = at + size;
    while at + 8 <= end {
        let (page, len) = (word(&out, at), word(&out, at + 4));
        for entry in (at + 8..at + len).step_by(2) {
            let entry = usize::from(u16::from_le_bytes([out[entry], out[entry + 1]]));
            if entry >> 12 == 10 {
                let place = page + (entry & 0xFFF);
                let old = u64::from_le_bytes(out[place..place + 8].try_into().expect("inside"));
                let new = old - image.preferred_image_base() + base;
                out[place..place + 8].copy_from_slice(&new.to_le_bytes());
            }
        }
        at += len.max(8);
    }
    out
}
