//! Generated fixtures for the Autopilot tests: a tiny game EXE with one readable and
//! one packed-looking code section, its install folder, a project folder and a
//! mission file. Nothing here comes from a real game.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use sledgehammer_autopilot::mission::Mission;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

/// RVA of the readable function in `.text`.
pub const FN_RVA: u32 = 0x1000 + 0x100;
/// First RVA of the packed-looking section.
pub const PACKED_RVA: u32 = 0x1000 + 0x10000;
/// Size of the packed-looking section.
pub const PACKED_LEN: u32 = 0x2000;

/// Bytes as random as compressed or encrypted code (xorshift64).
pub fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.extend_from_slice(&seed.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// A PE32+ image: `.text` with one small function, `.packed` (executable, high
/// entropy, so recon marks it opaque), `.rdata` and `.pdata`.
pub fn game_exe() -> Vec<u8> {
    let text_rva = section_rva(0);
    let packed_rva = section_rva(1);
    let rdata_rva = section_rva(2);
    let pdata_rva = section_rva(3);
    assert_eq!(packed_rva, PACKED_RVA);

    let mut text = Blob::code(text_rva, 0x1000);
    let body = [
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
        0xB8, 0x2A, 0x00, 0x00, 0x00, // mov eax, 42
        0x48, 0x83, 0xC4, 0x28, 0xC3, // add rsp, 0x28; ret
    ];
    text.put(0x100, &body);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    pdata.put_u32(0, FN_RVA);
    pdata.put_u32(4, FN_RVA + body.len() as u32);
    pdata.put_u32(8, unwind);

    PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(
            ".packed",
            SCN_CODE,
            noise(PACKED_LEN as usize, 0x9E37_79B9_7F4A_7C15),
        )
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 12)
        .build_file()
}

/// A fixture world in a temporary folder: `game/<exe>`, `project/`, `autopilot.toml`.
pub struct World {
    pub tmp: tempfile::TempDir,
    pub root: PathBuf,
    pub game: PathBuf,
    pub exe: PathBuf,
    pub project: PathBuf,
    pub mission_path: PathBuf,
}

impl World {
    /// A world whose EXE is called `exe_name`, with mission lines `extra` appended
    /// to the defaults (consent never, backend none).
    pub fn new(exe_name: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        Self::at(tmp, &root, exe_name)
    }

    /// A world under `root` (inside `tmp`).
    pub fn at(tmp: tempfile::TempDir, root: &Path, exe_name: &str) -> Self {
        let game = root.join("game");
        let project = root.join("project");
        fs::create_dir_all(&game).unwrap();
        fs::create_dir_all(&project).unwrap();
        let exe = game.join(exe_name);
        fs::write(&exe, game_exe()).unwrap();
        let mission_path = root.join("autopilot.toml");
        let w = Self {
            tmp,
            root: root.to_path_buf(),
            game,
            exe,
            project,
            mission_path,
        };
        w.write_mission("");
        w
    }

    /// Writes the mission file with `extra` TOML appended to `[game]`'s defaults.
    /// `extra` may hold whole sections.
    pub fn write_mission(&self, extra: &str) {
        fs::write(
            &self.mission_path,
            mission_text(&self.exe, &self.project, extra),
        )
        .unwrap();
    }

    /// Loads the mission file.
    pub fn mission(&self) -> Mission {
        Mission::load(&self.mission_path).unwrap()
    }

    /// Writes an empty file at `rel` inside the install folder.
    pub fn install_file(&self, rel: &str) {
        let path = self.game.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"").unwrap();
    }
}

/// A mission naming `exe` and `project`, plus `extra`.
pub fn mission_text(exe: &Path, project: &Path, extra: &str) -> String {
    format!(
        "schema = \"sledgehammer.autopilot-mission/1\"\n\
         [game]\n\
         exe = {exe:?}\n\
         project = {project:?}\n\
         {extra}\n",
        exe = exe.to_str().unwrap(),
        project = project.to_str().unwrap(),
    )
}

/// An engine pack that recognises any install folder holding `engine.marker`.
/// `titles` and `hazards` are JSON array bodies.
pub fn marker_pack(id: &str, titles: &str, hazards: &str) -> String {
    format!(
        r#"{{"schema":"sledgehammer.engine-pack/1","id":"{id}","version":1,
        "maintained_in":"tests","recognise":[{{"signal":"install_file","suffix":"engine.marker","weight":1}}],
        "min_recognition":1,"sources":[],"hashes":[],"recipes":[],"hazards":[{hazards}],
        "titles":[{titles}],"oracles":[]}}"#
    )
}

/// A title entry for [`marker_pack`].
pub fn title(id: &str, exe: &str, role: &str) -> String {
    format!(r#"{{"id":"{id}","exe":"{exe}","role":"{role}","note":"fixture"}}"#)
}

/// A hazard entry for [`marker_pack`].
pub fn hazard(id: &str, titles: &str, effect: &str) -> String {
    format!(
        r#"{{"id":"{id}","titles":[{titles}],"effect":"{effect}","reason":"fixture hazard {id}","origin":"own"}}"#
    )
}

/// A generated EXE with four functions whose answers are known: two reach a string,
/// one has no string, one writes a global.
pub struct RichExe {
    pub bytes: Vec<u8>,
    pub fn_script: u32,
    pub fn_console: u32,
    pub fn_init_rtti: u32,
    pub fn_asset: u32,
    pub global_rtti: u32,
}

/// The generated EXE.
pub fn rich_exe() -> RichExe {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let str_script_rva = rdata.put(0x200, b"BindScriptFunc_Unique\0");
    let str_asset_rva = rdata.put(0x260, b"LoadGameArchive_Unique\0");

    let mut data = Blob::data(data_rva, 0x1000);
    let global_rtti = data.put(0x100, &[0u8; 16]);

    let mut text = Blob::code(text_rva, 0x2000);

    // 1. fn_script: mid-function `lea rcx, [rip + disp32]` at +10 into the function!
    //    sub rsp, 0x28; mov eax, 0x10203040; nop; lea rcx, [rip+disp32]; xor eax, eax; add rsp, 0x28; ret
    let fn_script = text_rva + 0x100;
    let lea_script_rva = fn_script + 10;
    let disp_script = (i64::from(str_script_rva) - i64::from(lea_script_rva + 7)) as i32;
    let mut body_script = vec![
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28 (4)
        0xB8, 0x40, 0x30, 0x20, 0x10, // mov eax, 0x10203040 (5)
        0x90, // nop (1) -> offset 10
        0x48, 0x8D, 0x0D, // lea rcx, [rip + disp32] (7)
    ];
    body_script.extend_from_slice(&disp_script.to_le_bytes());
    body_script.extend_from_slice(&[0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x100, &body_script);

    // 2. fn_console: stringless function with unique bytes.
    let fn_console = text_rva + 0x180;
    let body_console = [
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x83, 0xEC, 0x20, 0xB8, 0x77, 0x66, 0x55, 0x44, 0x48,
        0x83, 0xC4, 0x20, 0xC3,
    ];
    text.put(0x180, &body_console);

    // 3. fn_init_rtti: writes global_rtti via RIP-relative `mov [rip+disp32], rcx` and loads via `lea rax, [rip+disp32]`.
    let fn_init_rtti = text_rva + 0x200;
    let mov_rtti_rva = fn_init_rtti + 9;
    let disp_rtti = (i64::from(global_rtti) - i64::from(mov_rtti_rva + 7)) as i32;
    let mut body_rtti = vec![
        0x48, 0x83, 0xEC, 0x30, // sub rsp, 0x30 (4)
        0xB8, 0xAA, 0xBB, 0xCC, 0xDD, // mov eax, 0xDDCCBBAA (5) -> offset 9
        0x48, 0x89, 0x0D, // mov [rip + disp32], rcx (7)
    ];
    body_rtti.extend_from_slice(&disp_rtti.to_le_bytes());
    body_rtti.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30, 0xC3]);
    text.put(0x200, &body_rtti);

    // 4. fn_asset: references LoadGameArchive_Unique mid-function at +4.
    let fn_asset = text_rva + 0x280;
    let lea_asset_rva = fn_asset + 4;
    let disp_asset = (i64::from(str_asset_rva) - i64::from(lea_asset_rva + 7)) as i32;
    let mut body_asset = vec![
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40 (4)
        0x48, 0x8D, 0x15, // lea rdx, [rip + disp32] (7)
    ];
    body_asset.extend_from_slice(&disp_asset.to_le_bytes());
    body_asset.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x40, 0xC3]);
    text.put(0x280, &body_asset);

    let entries = [
        (fn_script, fn_script + body_script.len() as u32),
        (fn_console, fn_console + body_console.len() as u32),
        (fn_init_rtti, fn_init_rtti + body_rtti.len() as u32),
        (fn_asset, fn_asset + body_asset.len() as u32),
    ];
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    RichExe {
        bytes,
        fn_script,
        fn_console,
        fn_init_rtti,
        fn_asset,
        global_rtti,
    }
}

// ---- the fake `claude` ----

/// Compiles a standalone test fixture once into a shared target-tmp cache so parallel
/// test processes (including cargo-nextest) reuse the binary without re-invoking `rustc`.
fn cached_fixture(name: &str, src: &Path) -> PathBuf {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let cache_dir = base.parent().unwrap_or(base).join("sh-test-fixtures");
    fs::create_dir_all(&cache_dir).unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let ver = std::process::Command::new(&rustc)
        .arg("--version")
        .output()
        .map(|o| o.stdout)
        .unwrap_or_default();
    let bytes = fs::read(src).unwrap();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes.iter().chain(&ver) {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let dest = cache_dir.join(format!(
        "fake-{name}-{hash:016x}{}",
        std::env::consts::EXE_SUFFIX
    ));
    if dest.is_file() {
        return dest;
    }
    let stage = tempfile::tempdir_in(&cache_dir).unwrap();
    let tmp = stage
        .path()
        .join(format!("fake-{name}{}", std::env::consts::EXE_SUFFIX));
    let out = std::process::Command::new(&rustc)
        .args(["--edition", "2021", "-C", "opt-level=0", "-o"])
        .arg(&tmp)
        .arg(src)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "building the fake {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    if fs::rename(&tmp, &dest).is_err() && !dest.is_file() {
        fs::copy(&tmp, &dest).expect("install cached fake fixture");
    }
    dest
}

/// Builds `tests/fixtures/fake_claude.rs` once into the shared test fixture cache and
/// returns the program. It plays back scripts ([`script`]); it never talks to a model.
pub fn fake_claude() -> &'static Path {
    use std::sync::OnceLock;
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake_claude.rs");
        cached_fixture("claude", &src)
    })
}

/// Builds `tests/fixtures/fake_launcher.rs` once into the shared test fixture cache and
/// returns the program: a launcher that starts no game and obeys control files instead.
pub fn fake_launcher() -> &'static Path {
    use std::sync::OnceLock;
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake_launcher.rs");
        cached_fixture("launcher", &src)
    })
}

/// `[model]` mission lines that run the fake `claude`, plus `more` model lines.
pub fn fake_model(more: &str) -> String {
    format!(
        "[model]\nbackend = \"claude-code\"\nclaude = {:?}\n{more}\n",
        fake_claude().to_str().unwrap()
    )
}

/// The folder a run's fake `claude` reads its script from and writes its record to.
pub fn script_dir(run_dir: &Path) -> PathBuf {
    let dir = run_dir.join("fake-claude");
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Scripts invocation `n`: it prints `out` and exits with `exit`.
pub fn script(run_dir: &Path, n: usize, out: &str, exit: i32) {
    let dir = script_dir(run_dir);
    fs::write(dir.join(format!("{n}.out")), out).unwrap();
    fs::write(dir.join(format!("{n}.exit")), exit.to_string()).unwrap();
}

/// Makes invocation `n` sleep before it answers.
pub fn script_sleep(run_dir: &Path, n: usize, ms: u64) {
    fs::write(
        script_dir(run_dir).join(format!("{n}.sleep_ms")),
        ms.to_string(),
    )
    .unwrap();
}

/// Makes invocation `n` start a process of its own that writes `n.lingered` in the script
/// folder after `ms` milliseconds, unless it is killed first.
pub fn script_linger(run_dir: &Path, n: usize, ms: u64) {
    fs::write(
        script_dir(run_dir).join(format!("{n}.linger_ms")),
        ms.to_string(),
    )
    .unwrap();
}

/// Makes invocation `n` append journal lines as the MCP server would (`{seq}` is filled in).
pub fn script_journal(run_dir: &Path, n: usize, lines: &str) {
    fs::write(script_dir(run_dir).join(format!("{n}.append")), lines).unwrap();
}

/// The arguments invocation `n` was started with.
pub fn args_of(run_dir: &Path, n: usize) -> Vec<String> {
    fs::read_to_string(script_dir(run_dir).join(format!("{n}.args")))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// What invocation `n` read on stdin.
pub fn stdin_of(run_dir: &Path, n: usize) -> String {
    fs::read_to_string(script_dir(run_dir).join(format!("{n}.stdin"))).unwrap()
}

/// How many times the fake `claude` ran in this run.
pub fn invocations(run_dir: &Path) -> usize {
    fs::read_dir(script_dir(run_dir))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".args"))
        .count()
}

/// A `result` line of a successful session.
pub fn ok_result(cost: f64) -> String {
    format!(
        "{{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"sess-1\"}}\n\
         {{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"done\",\"session_id\":\"sess-1\",\"num_turns\":12,\"total_cost_usd\":{cost}}}\n"
    )
}

// ---- pictures for the screens helper ----

/// A 16 x 16 baseline JPEG of one flat colour, made here so the tests need no image
/// library: quantizer 1, a 4-bit code per DC size and a 1-bit end-of-block. The fake
/// `claude` decodes it back to its colour.
pub fn flat_jpeg(rgb: [u8; 3]) -> Vec<u8> {
    let [r, g, b] = rgb.map(f64::from);
    let ycc = [
        0.299 * r + 0.587 * g + 0.114 * b,
        -0.168_736 * r - 0.331_264 * g + 0.5 * b + 128.0,
        0.5 * r - 0.418_688 * g - 0.081_312 * b + 128.0,
    ];
    let mut out = vec![0xFF, 0xD8];
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0,
    ]);
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    out.extend_from_slice(&[1u8; 64]);
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 8, 0, 16, 0, 16, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0,
    ]);
    // DC: twelve sizes, codes 0000 to 1011.
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x1F, 0x00]);
    let mut counts = [0u8; 16];
    counts[3] = 12;
    out.extend_from_slice(&counts);
    out.extend(0u8..12);
    // AC: end-of-block only, code 0.
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x10]);
    let mut counts = [0u8; 16];
    counts[0] = 1;
    out.extend_from_slice(&counts);
    out.push(0);
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x0C, 3, 1, 0, 2, 0, 3, 0, 0, 63, 0]);
    let mut bits: Vec<bool> = Vec::new();
    let mut put = |value: u32, n: u32| {
        for i in (0..n).rev() {
            bits.push((value >> i) & 1 == 1);
        }
    };
    let dc = ycc.map(|c| (8.0 * (c - 128.0)).round() as i32);
    for mcu in 0..4 {
        for c in dc {
            let diff = if mcu == 0 { c } else { 0 };
            let size = 32 - diff.unsigned_abs().leading_zeros();
            put(size, 4);
            let v = if diff >= 0 {
                diff
            } else {
                diff + (1 << size) - 1
            };
            put(v as u32, size);
            put(0, 1);
        }
    }
    while !bits.len().is_multiple_of(8) {
        bits.push(true);
    }
    for byte in bits.chunks(8) {
        let b = byte
            .iter()
            .fold(0u8, |acc, &bit| (acc << 1) | u8::from(bit));
        out.push(b);
        if b == 0xFF {
            out.push(0);
        }
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Standard base64, as a picture travels.
pub fn b64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Tells the fake `claude` of `run_dir` how to read screens: lines of
/// `R G B <answer JSON>`, `* <answer JSON>` or `R G B refuse`.
pub fn screens(run_dir: &Path, lines: &str) {
    fs::write(script_dir(run_dir).join("screens"), lines).unwrap();
}

/// The mean colours invocation `n` decoded from its pictures.
pub fn colours_of(run_dir: &Path, n: usize) -> Vec<[u8; 3]> {
    fs::read_to_string(script_dir(run_dir).join(format!("{n}.colour")))
        .unwrap()
        .lines()
        .map(|l| {
            let v: Vec<u8> = l.split(' ').map(|p| p.parse().unwrap()).collect();
            [v[0], v[1], v[2]]
        })
        .collect()
}
