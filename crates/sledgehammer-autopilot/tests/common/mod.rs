//! Generated fixtures for the Autopilot tests: a tiny game EXE with one readable and
//! one packed-looking code section, its install folder, a project folder and a
//! mission file. Nothing here comes from a real game.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use sledgehammer_autopilot::mission::Mission;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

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
