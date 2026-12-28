//! A whole hunt in a made-up game: a program image with a dozen small functions, a heap with
//! a player in it, and numbers as a screen would show them.

use iced_x86::code_asm::*;
use iced_x86::{Code, Instruction, MemoryOperand, Register};
use sledgehammer_emu::frozen::effects::{effects, Does, Group, Hint, Slot};
use sledgehammer_emu::frozen::hunt::{hunt, Change, Limits, Passed};
use sledgehammer_emu::frozen::survey::{survey, Number, Survey};
use sledgehammer_emu::frozen::{Args, End, Region, Runner, Source, World};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE as BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

const HEAP: u64 = 0x2_0000_0000;
const THREAD: u64 = 0x3_0000_0000;
const PLAYER: u64 = HEAP + 0x1040;
const STREAM: u64 = HEAP + 0x3000;
/// Where the program keeps the address of the player.
const PLAYER_GLOBAL: u64 = BASE + section_rva(2) as u64 + 0x40;

// Fields of the player.
const HEALTH: i32 = 0x8;
const MAX_HEALTH: i32 = 0xC;
const STAMINA: i32 = 0x10;
const GOLD: i32 = 0x100;

// More of the player, for a game with several of them and with houses.
const HOME: i32 = 0x20;
const FRIENDS: i32 = 0x30;
const MOOD: i32 = 0x50;
/// How many live in a house.
const RESIDENTS: i32 = 0x8;
/// Where the program keeps the address 8 bytes before the player's table, for the function
/// that makes one. The address itself would look like a player.
const TABLE_GLOBAL: u64 = PLAYER_GLOBAL + 8;

/// The functions of the game, in the order they are laid out.
const NAMES: [&str; 20] = [
    "Player::heal",
    "Player::tire",
    "give_gold",
    "Player::set_gold",
    "Player::hurt",
    "Stream::advance",
    "main_loop",
    "spin",
    "wide",
    "crash",
    "nothing",
    "Player::greet",
    "Player::move_in",
    "Player::befriend",
    "Player::remake",
    "Player::visit",
    "clean",
    "insult",
    "any_text",
    "write_text",
];

struct Game {
    regions: Vec<Region>,
    memory: Vec<Vec<u8>>,
    functions: Vec<u64>,
}

impl Source for Game {
    fn regions(&self) -> &[Region] {
        &self.regions
    }
    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        self.regions
            .iter()
            .zip(&self.memory)
            .find(|(r, _)| (r.start..r.start + r.len).contains(&address))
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

impl Game {
    fn at(&self, name: &str) -> u64 {
        self.functions[NAMES.iter().position(|n| *n == name).expect("a known name")]
    }

    fn name(&self, at: u64) -> &'static str {
        NAMES[self
            .functions
            .iter()
            .position(|f| *f == at)
            .expect("a known function")]
    }

    fn put(&mut self, address: u64, bytes: &[u8]) {
        let i = self
            .regions
            .iter()
            .position(|r| (r.start..r.start + r.len).contains(&address))
            .expect("mapped");
        let at = (address - self.regions[i].start) as usize;
        self.memory[i][at..at + bytes.len()].copy_from_slice(bytes);
    }
}

/// `mov register, [rip + the global]`.
fn load_player(register: Register) -> Instruction {
    load(register, PLAYER_GLOBAL)
}

fn load(register: Register, global: u64) -> Instruction {
    let global = MemoryOperand::with_base_displ(Register::RIP, global as i64);
    Instruction::with2(Code::Mov_r64_rm64, register, global).unwrap()
}

fn code(name: &str, others: &[u64]) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    let place = |name: &str| others[NAMES.iter().position(|n| *n == name).unwrap()];
    let ip = place(name);
    (|| -> Result<(), IcedError> {
        match name {
            // Adds, and stops at the maximum.
            "Player::heal" => {
                a.mov(eax, dword_ptr(rcx + HEALTH))?;
                a.add(eax, edx)?;
                a.cmp(eax, dword_ptr(rcx + MAX_HEALTH))?;
                a.cmovg(eax, dword_ptr(rcx + MAX_HEALTH))?;
                a.mov(dword_ptr(rcx + HEALTH), eax)?;
            }
            // Takes a decimal number, in a VEX instruction.
            "Player::tire" => {
                a.vmovss(xmm0, dword_ptr(rcx + STAMINA))?;
                a.vsubss(xmm0, xmm0, xmm1)?;
                a.vmovss(dword_ptr(rcx + STAMINA), xmm0)?;
            }
            // Finds the player on its own.
            "give_gold" => {
                a.add_instruction(load_player(Register::RAX))?;
                a.add(dword_ptr(rax + GOLD), ecx)?;
            }
            "Player::set_gold" => a.mov(dword_ptr(rcx + GOLD), edx)?,
            // Not virtual: only the call in the main loop says whose it is.
            "Player::hurt" => a.sub(dword_ptr(rcx + HEALTH), edx)?,
            // Made for a stream, and changes the player when it gets the player.
            "Stream::advance" => a.add(dword_ptr(rcx + HEALTH), edx)?,
            "main_loop" => {
                a.sub(rsp, 0x28)?;
                a.add_instruction(load_player(Register::RCX))?;
                a.xor(edx, edx)?;
                a.call(others[4])?;
                a.add(rsp, 0x28)?;
            }
            "spin" => {
                let mut again = a.create_label();
                a.set_label(&mut again)?;
                a.inc(eax)?;
                a.jmp(again)?;
            }
            // AVX-512, which the interpreter leaves alone.
            "wide" => a.vaddps(zmm16, zmm1, zmmword_ptr(rcx))?,
            "crash" => {
                a.xor(eax, eax)?;
                a.mov(dword_ptr(rax), ecx)?;
            }
            "Player::greet" => a.mov(rax, qword_ptr(rcx))?,
            "Player::move_in" => {
                a.inc(dword_ptr(rdx + RESIDENTS))?;
                a.mov(qword_ptr(rcx + HOME), rdx)?;
            }
            "Player::befriend" => {
                a.mov(rax, qword_ptr(rcx + FRIENDS + 8))?;
                a.mov(r8, qword_ptr(rdx))?;
                a.mov(qword_ptr(rax), rdx)?;
                a.add(qword_ptr(rcx + FRIENDS + 8), 8)?;
            }
            "Player::remake" => {
                a.add_instruction(load(Register::RAX, TABLE_GLOBAL))?;
                a.add(rax, 8)?;
                a.mov(qword_ptr(rcx), rax)?;
                a.mov(dword_ptr(rcx + GOLD), 9)?;
            }
            // What it calls is hidden behind a condition that is never true here.
            "Player::visit" => {
                let mut out = a.create_label();
                a.sub(rsp, 0x28)?;
                a.cmp(edx, 0x7777)?;
                a.jne(out)?;
                a.mov(rbx, rcx)?;
                a.call(place("insult"))?;
                a.mov(rcx, rbx)?;
                a.call(place("any_text"))?;
                a.mov(rcx, qword_ptr(rbx + HOME))?;
                a.call(place("clean"))?;
                a.set_label(&mut out)?;
                a.add(rsp, 0x28)?;
            }
            // Takes a house, and nothing in the game's tables says so.
            "clean" => a.mov(dword_ptr(rcx + 0x10), edx)?,
            "insult" => a.sub(dword_ptr(rcx + MOOD), edx)?,
            // Anything goes in here: a player and a stream.
            "any_text" => a.mov(dword_ptr(rcx + 0x70), edx)?,
            "write_text" => {
                a.add(dword_ptr(rcx + HEALTH), 0)?;
                a.call(place("any_text"))?;
            }
            _ => a.xor(eax, eax)?,
        }
        a.ret()
    })()
    .unwrap();
    a.assemble(ip).unwrap()
}

/// The game with `health` of 120.
fn game(health: u32) -> Game {
    let rva = |i: usize| (0x1000 + i * 0x40) as u32;
    let functions: Vec<u64> = (0..NAMES.len()).map(|i| BASE + u64::from(rva(i))).collect();
    let mut text = Blob::code(section_rva(0), 0x1000);
    let mut unwind = Blob::data(section_rva(3), 0x1000);
    // Nothing is pushed in any of them, as far as the unwind data says.
    let info = unwind.put(0x800, &[1, 0, 0, 0]);
    for (i, name) in NAMES.iter().enumerate() {
        let bytes = code(name, &functions);
        assert!(bytes.len() <= 0x40, "{name}");
        text.put(i * 0x40, &bytes);
        unwind.put_u32(i * 12, rva(i));
        unwind.put_u32(i * 12 + 4, rva(i) + bytes.len() as u32);
        unwind.put_u32(i * 12 + 8, info);
    }
    let mut tables = Blob::data(section_rva(1), 0x1000);
    let of = |names: &[&str]| -> Vec<u32> {
        names
            .iter()
            .map(|n| rva(NAMES.iter().position(|x| x == n).unwrap()))
            .collect()
    };
    let player = tables.put_rtti_vtable(
        0,
        BASE,
        ".?AVPlayer@@",
        &of(&[
            "Player::greet",
            "Player::heal",
            "Player::tire",
            "Player::set_gold",
            "Player::move_in",
            "Player::befriend",
            "Player::remake",
            "Player::visit",
        ]),
    );
    let stream = tables.put_rtti_vtable(
        0x200,
        BASE,
        ".?AVStream@@",
        &of(&["Stream::advance", "write_text"]),
    );
    let mut data = Blob::data(section_rva(2), 0x1000);
    data.put_u64(
        (PLAYER_GLOBAL - BASE) as usize - section_rva(2) as usize,
        PLAYER,
    );
    data.put_u64(
        (TABLE_GLOBAL - BASE) as usize - section_rva(2) as usize,
        BASE + u64::from(player) - 8,
    );

    let image = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, tables.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, unwind.bytes)
        .data_directory(3, section_rva(3), NAMES.len() as u32 * 12)
        .build_mapped();
    let region = |start: u64, len: usize, writable, executable, private| Region {
        start,
        len: len as u64,
        writable,
        executable,
        private,
    };
    let writable = section_rva(2) as usize;
    let after = section_rva(3) as usize;
    let mut game = Game {
        regions: vec![
            region(BASE, 0x1000, false, false, false),
            region(BASE + 0x1000, 0x10000, false, true, false),
            region(BASE + 0x11000, writable - 0x11000, false, false, false),
            region(BASE + writable as u64, after - writable, true, false, false),
            region(
                BASE + after as u64,
                image.len() - after,
                false,
                false,
                false,
            ),
            region(HEAP, 0x10000, true, false, true),
            region(THREAD, 0x2000, true, false, true),
        ],
        memory: vec![
            image[..0x1000].to_vec(),
            image[0x1000..0x11000].to_vec(),
            image[0x11000..writable].to_vec(),
            image[writable..after].to_vec(),
            image[after..].to_vec(),
            vec![0; 0x10000],
            vec![0; 0x2000],
        ],
        functions,
    };
    game.put(PLAYER, &(BASE + u64::from(player)).to_le_bytes());
    game.put(PLAYER + HEALTH as u64, &health.to_le_bytes());
    game.put(PLAYER + MAX_HEALTH as u64, &120u32.to_le_bytes());
    game.put(PLAYER + STAMINA as u64, &64.4f32.to_le_bytes());
    game.put(PLAYER + GOLD as u64, &743u32.to_le_bytes());
    game.put(STREAM, &(BASE + u64::from(stream)).to_le_bytes());
    game.put(STREAM + HEALTH as u64, &3u32.to_le_bytes());
    // What the screen shows is drawn from a copy of the numbers.
    game.put(HEAP + 0x8000, &743u32.to_le_bytes());
    game
}

fn screen(health: u32) -> Vec<Number> {
    [("health", health), ("stamina", 64), ("gold", 743)]
        .map(|(name, value)| Number {
            name: name.into(),
            value,
        })
        .into()
}

#[test]
fn the_numbers_on_the_screen_lead_to_the_player() {
    let game = game(87);
    let world = World::new(&game).unwrap();
    assert_eq!(world.functions.len(), NAMES.len());
    let found: Survey = survey(&world, &screen(87));
    assert_eq!(found.places, [1, 1, 2]);
    let at: Vec<u64> = found.cells.iter().map(|c| c.at).collect();
    for field in [HEALTH, STAMINA, GOLD] {
        assert!(at.contains(&(PLAYER + field as u64)), "{field:#x}");
    }
    assert!(found.objects.contains(&PLAYER));
    let objects: Vec<&u64> = found.classes.values().flat_map(|c| &c.objects).collect();
    assert_eq!(objects, [&PLAYER, &STREAM]);
}

/// Every lead as text, in the order of the report.
fn leads(health: u32) -> Vec<String> {
    let game = game(health);
    let world = World::new(&game).unwrap();
    let numbers = screen(health);
    let found = survey(&world, &numbers);
    let hunt = hunt(&world, &found, &Limits::default(), &|_| ());
    assert_eq!(hunt.tried, NAMES.len());
    let mut out: Vec<String> = hunt
        .leads
        .iter()
        .map(|lead| {
            format!(
                "{} {} {} by argument {} ({}){}",
                game.name(lead.function),
                match lead.change {
                    Change::Adds => "adds to",
                    Change::Subtracts => "subtracts from",
                    Change::Sets => "sets",
                },
                numbers[lead.cell.number].name,
                lead.argument,
                match lead.passed {
                    Some(Passed::Whole) => "whole",
                    Some(Passed::Decimal) => "decimal",
                    None => "unknown",
                },
                if lead.fitting { "" } else { ", unsure" },
            )
        })
        .collect();
    out.sort();
    out
}

const ALL: [&str; 6] = [
    "Player::heal adds to health by argument 2 (whole)",
    "Player::hurt subtracts from health by argument 2 (whole)",
    "Player::set_gold sets gold by argument 2 (whole)",
    "Player::tire subtracts from stamina by argument 2 (decimal)",
    "Stream::advance adds to health by argument 2 (whole), unsure",
    "give_gold adds to gold by argument 1 (whole)",
];

#[test]
fn a_hunt_finds_what_each_function_does_and_whose_it_is() {
    assert_eq!(leads(87), ALL);
}

#[test]
fn healing_is_found_at_nearly_full_health_too() {
    // Healing hits the maximum in the first pass. The second one starts lower.
    assert_eq!(leads(118), ALL);
}

#[test]
fn a_call_changes_nothing_for_the_next_one() {
    let game = game(87);
    let world = World::new(&game).unwrap();
    let mut runner = Runner::new(&world);
    let health = PLAYER + HEALTH as u64;
    let hurt = Args {
        whole: [PLAYER, 30, 0, 0],
        ..Args::default()
    };
    for _ in 0..3 {
        let outcome = runner.call(game.at("Player::hurt"), &hurt, 100, |_, _| ());
        assert_eq!((outcome.end, outcome.steps), (End::Returned, 2));
        assert_eq!(runner.space.u32(health), Some(57));
        assert_eq!(runner.space.changed_cells(), 1);
    }
    assert_eq!(
        world.u32(health),
        Some(87),
        "the frozen moment stays as it was"
    );

    runner.space.start_from(&[(health, 50)]);
    for _ in 0..2 {
        runner.call(game.at("Player::hurt"), &hurt, 100, |_, _| ());
        assert_eq!(runner.space.u32(health), Some(20));
        assert_eq!(runner.space.changed_cells(), 1);
    }
}

#[test]
fn runs_that_go_wrong_end_and_say_how() {
    let game = game(87);
    let world = World::new(&game).unwrap();
    let mut runner = Runner::new(&world);
    for (name, end) in [
        ("nothing", End::Returned),
        ("spin", End::Budget),
        ("wide", End::Unsupported),
        ("crash", End::Fault),
    ] {
        let args = Args {
            whole: [PLAYER; 4],
            ..Args::default()
        };
        let outcome = runner.call(game.at(name), &args, 1_000, |_, _| ());
        assert_eq!(outcome.end, end, "{name}");
    }
}

#[test]
fn a_run_tells_which_functions_it_enters() {
    let game = game(87);
    let world = World::new(&game).unwrap();
    let mut entered = Vec::new();
    Runner::new(&world).call(game.at("main_loop"), &Args::default(), 100, |to, cpu| {
        entered.push((game.name(to), cpu.gpr[sledgehammer_emu::cpu::RCX]));
    });
    assert_eq!(entered, [("main_loop", 0), ("Player::hurt", PLAYER)]);
}

#[test]
fn packed_code_stays_closed() {
    const FUNCTIONS: u32 = 500;
    let mut code = Blob::code(section_rva(0), FUNCTIONS as usize * 16);
    let mut unwind = Blob::data(section_rva(1), FUNCTIONS as usize * 12);
    // Noise, as a packer leaves it.
    let mut x = 1u32;
    for byte in &mut code.bytes {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (x >> 24) as u8;
    }
    for i in 0..FUNCTIONS {
        unwind.put_u32(i as usize * 12, section_rva(0) + i * 16);
        unwind.put_u32(i as usize * 12 + 4, section_rva(0) + i * 16 + 16);
    }
    let image = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".pdata", SCN_RDATA, unwind.bytes)
        .data_directory(3, section_rva(1), FUNCTIONS * 12)
        .build_mapped();
    let game = Game {
        regions: vec![Region {
            start: BASE,
            len: image.len() as u64,
            writable: false,
            executable: true,
            private: false,
        }],
        memory: vec![image],
        functions: Vec::new(),
    };
    let refused = World::new(&game).err().expect("refused");
    assert!(refused.contains("packed or encrypted"), "{refused}");
}

/// The game with three players and three houses, and what the functions do to them.
fn effects_on_players_and_houses(hints: &[(&str, usize, Option<usize>)]) -> Vec<String> {
    const PLAYERS: [u64; 3] = [PLAYER, HEAP + 0x1240, HEAP + 0x1440];
    const HOUSES: [u64; 3] = [HEAP + 0x2000, HEAP + 0x2040, HEAP + 0x2080];
    let mut game = game(50);
    let mut table = [0; 8];
    assert!(game.read(PLAYER, &mut table));
    for (i, (&player, house)) in PLAYERS.iter().zip(HOUSES).enumerate() {
        game.put(player, &table);
        game.put(player + HEALTH as u64, &50u32.to_le_bytes());
        game.put(player + MAX_HEALTH as u64, &120u32.to_le_bytes());
        game.put(player + STAMINA as u64, &64.5f32.to_le_bytes());
        // Setting 0 to a number looks like adding it.
        game.put(player + GOLD as u64, &0u32.to_le_bytes());
        game.put(player + HOME as u64, &house.to_le_bytes());
        game.put(player + MOOD as u64, &40u32.to_le_bytes());
        // A list with one friend and room for three more.
        let list = HEAP + 0x4000 + i as u64 * 0x100;
        game.put(list, &PLAYERS[(i + 1) % 3].to_le_bytes());
        for (k, word) in [list, list + 8, list + 32].into_iter().enumerate() {
            game.put(player + FRIENDS as u64 + k as u64 * 8, &word.to_le_bytes());
        }
        game.put(house + RESIDENTS as u64, &1u32.to_le_bytes());
    }
    let world = World::new(&game).unwrap();
    let slot = |offset: i32, width, list| Slot {
        offset: offset as u32,
        width,
        list,
    };
    let groups = [
        Group {
            members: PLAYERS.into(),
            size: 0x200,
            id: None,
            fields: vec![
                slot(0, 8, false),
                slot(HEALTH, 4, false),
                slot(STAMINA, 4, false),
                slot(HOME, 8, false),
                slot(FRIENDS, 24, true),
                slot(MOOD, 4, false),
                slot(GOLD, 4, false),
            ],
        },
        Group {
            members: HOUSES.into(),
            size: 0x20,
            id: None,
            fields: vec![slot(RESIDENTS, 4, false)],
        },
    ];
    let classes = survey(&world, &screen(50)).classes;
    let hints: Vec<Hint> = hints
        .iter()
        .map(|&(name, argument, group)| Hint {
            function: game.at(name),
            argument,
            group,
        })
        .collect();
    let found = effects(
        &world,
        &groups,
        &classes,
        &hints,
        &Limits::default(),
        &|_| (),
    );
    assert_eq!(found.tried, NAMES.len());
    let mut out: Vec<String> = found
        .effects
        .iter()
        .map(|e| {
            let passed = match e.passed {
                Some(Passed::Whole) => " whole",
                Some(Passed::Decimal) => " decimal",
                None => "",
            };
            let does = match e.does {
                Does::Adds(k) => format!("adds {k}{passed}"),
                Does::Subtracts(k) => format!("subtracts {k}{passed}"),
                Does::Sets(k) => format!("sets {k}{passed}"),
                Does::Ties(k) => format!("ties {k}"),
                other => format!("{other:?}").to_lowercase(),
            };
            format!(
                "{} {} +{:#x} {does}{}{}",
                game.name(e.function),
                ["player", "house"][e.group],
                e.offset,
                match (e.fitting, e.guesses) {
                    (false, _) => ", unsure".into(),
                    (true, 0) => String::new(),
                    (true, n) => format!(", {n} guesses"),
                },
                if e.makes { ", makes one" } else { "" },
            )
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// What the functions do, by what is known without the program file.
const DONE: [&str; 13] = [
    "Player::befriend player +0x30 grows",
    "Player::heal player +0x8 adds 1 whole",
    "Player::hurt player +0x8 subtracts 1 whole, 1 guesses",
    "Player::move_in house +0x8 raises",
    // Nothing says that somebody moves into a house, so moving into a player is tried too.
    "Player::move_in player +0x20 changes",
    "Player::move_in player +0x20 ties 1",
    "Player::move_in player +0x8 raises",
    "Player::remake player +0x100 raises, makes one",
    "Player::set_gold player +0x100 sets 1 whole",
    "Player::tire player +0x10 subtracts 1 decimal",
    "clean house +0x10 sets 1 whole, 1 guesses",
    "give_gold player +0x100 adds 0 whole",
    "insult player +0x50 subtracts 1 whole",
];

#[test]
fn calling_functions_on_people_tells_what_each_one_does_to_them() {
    // `any_text` is left out: it is given players and streams, so it is for neither.
    assert_eq!(effects_on_players_and_houses(&[]), DONE);
}

#[test]
fn what_the_program_file_says_about_an_argument_is_no_guess() {
    let found = effects_on_players_and_houses(&[("clean", 0, Some(1))]);
    assert!(
        found.contains(&"clean house +0x10 sets 1 whole".to_owned()),
        "{found:#?}"
    );
}
