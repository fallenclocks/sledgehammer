//! A made-up game that saves and loads: the search has to tell the save from its other files, and
//! must leave the disk alone.

use iced_x86::code_asm::*;
use iced_x86::{Code, Instruction, MemoryOperand, Register};
use sledgehammer_emu::frozen::disk::{Disk, Held, Sought};
use sledgehammer_emu::frozen::saves::{hunt, Cell, Limits, Saves};
use sledgehammer_emu::frozen::survey::survey;
use sledgehammer_emu::frozen::{Region, Source, World};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE as BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

const THREAD: u64 = 0x3_0000_0000;
const LIBRARY: u64 = 0x7_0000_0000;
const IMPORTS: [&str; 5] = [
    "CreateFileA",
    "ReadFile",
    "WriteFile",
    "CloseHandle",
    "MoveFileA",
];
/// Health, then gold, then the day.
const HERO: u64 = BASE + section_rva(2) as u64 + 0x40;
const DONE: u64 = HERO + 0x20;
const DAY: u64 = HERO + 8;
/// The day once more, for the screen.
const DAY_SHOWN: u64 = HERO + 0x180;
const SOUND: u64 = HERO + 0x40;
const SAVE_PATH: u64 = BASE + section_rva(1) as u64 + 0x800;
const SETTINGS_PATH: u64 = SAVE_PATH + 0x40;
const PAGE_PATH: u64 = SAVE_PATH + 0x80;
/// What a menu shows of a save.
const SLOT: u64 = HERO + 0x100;
const SLOTS: u64 = BASE + section_rva(1) as u64 + 0x400;

const NAMES: [&str; 10] = [
    "save",
    "load",
    "write_settings",
    "world_ready",
    "continue",
    "new_game",
    "nothing",
    "count",
    "preview",
    "write_page",
];

fn at(name: &str) -> u64 {
    let i = NAMES.iter().position(|n| *n == name).expect("known");
    BASE + 0x1000 + i as u64 * 0x100
}

fn code(name: &str) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    let import = |a: &mut CodeAssembler, name: &str| {
        let i = IMPORTS.iter().position(|n| *n == name).expect("known");
        let slot = MemoryOperand::with_base_displ(Register::RIP, (SLOTS + i as u64 * 8) as i64);
        a.add_instruction(Instruction::with1(Code::Call_rm64, slot).unwrap())
    };
    let place = |a: &mut CodeAssembler, to: Register, at: u64| {
        let at = MemoryOperand::with_base_displ(Register::RIP, at as i64);
        a.add_instruction(Instruction::with2(Code::Lea_r64_m, to, at).unwrap())
    };
    // Opens `path`, and moves `len` bytes between it and `data`.
    let whole = |a: &mut CodeAssembler, writes: bool, path: u64, data: u64, len: i32| {
        a.push(rbx)?;
        a.sub(rsp, 0x50)?;
        place(a, Register::RCX, path)?;
        a.mov(edx, if writes { 0x4000_0000 } else { 0x8000_0000u32 })?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.mov(dword_ptr(rsp + 0x20), if writes { 2 } else { 3 })?;
        a.mov(dword_ptr(rsp + 0x28), 0x80)?;
        a.mov(qword_ptr(rsp + 0x30), 0)?;
        import(a, "CreateFileA")?;
        a.mov(rbx, rax)?;
        a.mov(rcx, rbx)?;
        place(a, Register::RDX, data)?;
        a.mov(r8d, len)?;
        a.lea(r9, qword_ptr(rsp + 0x40))?;
        a.mov(qword_ptr(rsp + 0x20), 0)?;
        import(a, if writes { "WriteFile" } else { "ReadFile" })?;
        a.mov(rcx, rbx)?;
        import(a, "CloseHandle")?;
        a.add(rsp, 0x50)?;
        a.pop(rbx)
    };
    let calls = |a: &mut CodeAssembler, all: &[&str]| -> Result<(), IcedError> {
        a.sub(rsp, 0x28)?;
        for name in all {
            a.call(at(name))?;
        }
        a.add(rsp, 0x28)
    };
    (|| -> Result<(), IcedError> {
        match name {
            "save" => whole(&mut a, true, SAVE_PATH, HERO, 0x10)?,
            "load" => whole(&mut a, false, SAVE_PATH, HERO, 0x10)?,
            "write_settings" => whole(&mut a, true, SETTINGS_PATH, SOUND, 0x40)?,
            "preview" => whole(&mut a, false, SAVE_PATH, SLOT, 0x10)?,
            "write_page" => whole(&mut a, true, PAGE_PATH, HERO, 0x8)?,
            "world_ready" => calls(&mut a, &["count", "nothing"])?,
            "continue" => calls(&mut a, &["load", "world_ready"])?,
            "new_game" => calls(&mut a, &["nothing", "world_ready"])?,
            "count" => {
                let done = MemoryOperand::with_base_displ(Register::RIP, DONE as i64);
                a.add_instruction(Instruction::with1(Code::Inc_rm32, done).unwrap())?;
            }
            _ => a.xor(eax, eax)?,
        }
        a.ret()
    })()
    .unwrap();
    a.assemble(at(name)).unwrap()
}

struct Game {
    regions: Vec<Region>,
    memory: Vec<Vec<u8>>,
}

impl Source for Game {
    fn regions(&self) -> &[Region] {
        &self.regions
    }
    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let mut all = self.regions.iter().zip(&self.memory);
        all.find(|(r, _)| (r.start..r.start + r.len).contains(&address))
            .and_then(|(r, bytes)| bytes.get((address - r.start) as usize..)?.get(..into.len()))
            .map(|from| into.copy_from_slice(from))
            .is_some()
    }
    fn modules(&self) -> &[u64] {
        &[BASE]
    }
    fn thread(&self) -> u64 {
        THREAD
    }
}

fn game() -> Game {
    let mut text = Blob::code(section_rva(0), 0x1000);
    let mut unwind = Blob::data(section_rva(3), 0x1000);
    let info = unwind.put(0x800, &[1, 0, 0, 0]);
    for (i, name) in NAMES.iter().enumerate() {
        let bytes = code(name);
        assert!(bytes.len() <= 0x100, "{name}");
        text.put(i * 0x100, &bytes);
        let start = 0x1000 + i as u32 * 0x100;
        unwind.put_u32(i * 12, start);
        unwind.put_u32(i * 12 + 4, start + bytes.len() as u32);
        unwind.put_u32(i * 12 + 8, info);
    }
    let mut tables = Blob::data(section_rva(1), 0x1000);
    let library = tables.put_cstr(0x100, "KERNEL32.dll");
    tables.put_u32(0, section_rva(1) + 0x200);
    tables.put_u32(12, library);
    tables.put_u32(16, section_rva(1) + 0x400);
    for (i, name) in IMPORTS.iter().enumerate() {
        // Two bytes of a hint stand before each name.
        let name = tables.put_cstr(0x282 + i * 0x20, name) - 2;
        tables.put_u64(0x200 + i * 8, name.into());
        tables.put_u64(0x400 + i * 8, LIBRARY + i as u64 * 0x10);
    }
    tables.put_cstr(0x800, "C:\\game\\hero.sav");
    tables.put_cstr(0x840, "C:\\game\\sound.ini");
    tables.put_cstr(0x880, "C:\\game\\hero.txt");
    let mut data = Blob::data(section_rva(2), 0x1000);
    data.put_u32(0x40, 93);
    data.put_u32(0x44, 743);
    data.put_u32(0x48, 3);
    data.put_u32(0x80, 70);
    data.put_u32((DAY_SHOWN - HERO) as usize + 0x40, 3);
    let image = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, tables.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, unwind.bytes)
        .data_directory(1, section_rva(1), 40)
        .data_directory(3, section_rva(3), NAMES.len() as u32 * 12)
        .build_mapped();
    let mut game = Game {
        regions: Vec::new(),
        memory: Vec::new(),
    };
    let ends = [
        0,
        section_rva(0) as usize,
        section_rva(1) as usize,
        section_rva(2) as usize,
        section_rva(3) as usize,
        image.len(),
    ];
    for (i, part) in ends.windows(2).enumerate() {
        game.regions.push(Region {
            start: BASE + part[0] as u64,
            len: (part[1] - part[0]) as u64,
            writable: i == 3,
            executable: i == 1,
            private: false,
        });
        game.memory.push(image[part[0]..part[1]].to_vec());
    }
    game.regions.push(Region {
        start: THREAD,
        len: 0x2000,
        writable: true,
        executable: false,
        private: true,
    });
    game.memory.push(vec![0; 0x2000]);
    game
}

/// A folder with an older save.
struct Folder;

impl Disk for Folder {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        let old = [80u32, 500, 2, 0].map(u32::to_le_bytes).concat();
        path.ends_with("hero.sav").then_some(old)
    }
    fn look(&self, path: &str) -> Option<(bool, u64)> {
        match path.trim_end_matches('\\').ends_with("game") {
            true => Some((true, 0)),
            false => path.ends_with("hero.sav").then_some((false, 16)),
        }
    }
    fn list(&self, _: &str) -> Vec<(String, bool, u64)> {
        vec![("hero.sav".into(), false, 16)]
    }
}

fn found(numbers: &[f64]) -> Saves {
    search(numbers, &[], &Folder)
}

fn search(numbers: &[f64], places: &[(usize, u64)], disk: &dyn Disk) -> Saves {
    let game = game();
    let world = World::new(&game).unwrap();
    let numbers: Vec<Sought> = (numbers.iter().enumerate())
        .map(|(number, &value)| Sought { number, value })
        .collect();
    let classes = survey(&world, &[]).classes;
    hunt(
        &world,
        disk,
        (&numbers, places),
        &classes,
        &Limits::default(),
        &|_| {},
    )
}

#[test]
fn the_number_on_the_screen_goes_into_the_save_and_comes_back_out() {
    let found = found(&[743.0]);
    let save = &found.writers[0];
    assert_eq!(save.function, at("save"), "{found:#x?}");
    assert_eq!((save.bytes, save.on_disk), (16, true));
    assert_eq!(save.numbers, [0]);
    let load = &found.readers[0];
    assert_eq!(load.function, at("load"));
    assert!(load.home());
    // The menu and the page about the hero have the number as well.
    let preview = &found.readers[1];
    assert_eq!(preview.function, at("preview"));
    assert!(preview.numbers == [0] && !preview.home());
    let page = found
        .writers
        .iter()
        .find(|w| w.function == at("write_page"));
    assert_eq!(page.expect("a file too").numbers, [0]);
    let other = found.writers.iter();
    let mut other = other.filter(|w| w.function == at("write_settings"));
    assert!(other.next().expect("a file too").numbers.is_empty());
}

/// No save was ever written here.
struct Empty;

impl Disk for Empty {
    fn read(&self, _: &str) -> Option<Vec<u8>> {
        None
    }
    fn look(&self, path: &str) -> Option<(bool, u64)> {
        let folder = path.trim_end_matches('\\').ends_with("game");
        folder.then_some((true, 0))
    }
    fn list(&self, _: &str) -> Vec<(String, bool, u64)> {
        Vec::new()
    }
}

#[test]
fn the_save_tells_apart_two_places_with_the_same_small_number() {
    // A 3 is everywhere, so nothing is claimed of it without places to try.
    assert!(found(&[3.0]).writers.iter().all(|w| w.cells.is_empty()));
    let found = search(&[3.0], &[(0, DAY_SHOWN), (0, DAY)], &Folder);
    let day = Cell {
        number: 0,
        at: DAY,
        held: Held::Whole(4),
    };
    assert_eq!(found.writers[0].function, at("save"));
    assert_eq!(found.writers[0].cells, [day], "{found:#x?}");
    assert_eq!(found.readers[0].function, at("load"));
    assert_eq!(found.readers[0].cells, [day]);
}

#[test]
fn a_save_that_is_not_on_the_disk_yet_is_loaded_too() {
    let found = search(&[743.0], &[], &Empty);
    assert!(!found.writers[0].on_disk);
    assert_eq!(found.readers[0].function, at("load"), "{found:#x?}");
    assert!(found.readers[0].home());
}

#[test]
fn without_a_number_nothing_is_claimed_but_the_save_still_comes_first() {
    let found = found(&[]);
    assert_eq!(found.writers[0].function, at("save"));
    assert!(found.readers.iter().any(|r| r.function == at("load")));
    assert!(found.readers.iter().all(|r| !r.home()));
    let all = found.writers.iter().chain(&found.readers);
    assert!(all.clone().count() > 2);
    assert!(all.clone().all(|l| l.numbers.is_empty()));
}

#[test]
fn a_number_that_no_file_has_proves_nothing() {
    let found = found(&[9_999.0]);
    assert!(found.writers.iter().all(|w| w.numbers.is_empty()));
    assert!(found.readers.iter().all(|r| r.numbers.is_empty()));
}

#[test]
fn what_runs_beside_the_load_and_elsewhere_too_may_be_the_ready_function() {
    let found = found(&[743.0]);
    assert_eq!(found.ready[0].function, at("world_ready"), "{found:#x?}");
    assert_eq!(found.ready[0].callers, 2);
    let last = found.ready.last().unwrap();
    assert_eq!((last.function, last.itself), (at("load"), true));
}
