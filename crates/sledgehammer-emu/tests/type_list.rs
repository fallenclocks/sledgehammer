//! A made-up game that keeps its own list of types, laid out in a way that no real engine
//! was looked at for. Classes made by scripts, functions for scripts and kinds of value
//! that work their names out are part of it.

use iced_x86::code_asm::*;
use iced_x86::{Code as Op, Instruction, MemoryOperand, Register};
use sledgehammer_emu::frozen::types::{find, Code, Field, Function, Member, Shape, TypeList};
use sledgehammer_emu::frozen::{Region, Source, World};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE as BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

const HEAP: u64 = 0x2_0000_0000;
const HEAP_LEN: usize = 0x2_0000;
/// Functions without an answer.
const EVENTS: usize = 40;
const THREAD: u64 = 0x3_0000_0000;
/// Where the program keeps its table of native functions.
const NATIVES: u64 = BASE + section_rva(2) as u64 + 0x100;

/// What differs from game to game.
#[derive(Debug, Clone, Copy)]
struct Style {
    list: Shape,
    /// Names are hashes of texts, and not pointers to them.
    hashed: bool,
    /// The texts are in memory.
    texts: bool,
    /// Objects behind all the others, each on a page of its own.
    far: usize,
}

const STYLE: Style = Style {
    list: Shape::RoomCount,
    hashed: true,
    texts: true,
    far: 0,
};

// A type: class table, size, list of fields, name, parent, list of functions, and the type
// that was made before it.
const TYPE_SIZE: u64 = 0x08;
const TYPE_FIELDS: u64 = 0x10;
const TYPE_NAME: u64 = 0x28;
const TYPE_PARENT: u64 = 0x30;
const TYPE_FUNCTIONS: u64 = 0x38;
const TYPE_BEFORE: u64 = 0x50;
// A field: name, number, offset, type, kind, flags.
const FIELD_NUMBER: u64 = 0x08;
const FIELD_OFFSET: u64 = 0x0C;
const FIELD_OWNER: u64 = 0x10;
const FIELD_KIND: u64 = 0x18;
const FIELD_FLAGS: u64 = 0x20;
/// Among the flags: the value stands in a block of its own.
const APART: u32 = 1 << 3;
// A function: name, number, list of parameters, list of what it keeps, what some of them
// wait for, type, result.
const FUNCTION_NUMBER: u64 = 0x08;
const FUNCTION_TAKES: u64 = 0x10;
const FUNCTION_KEEPS: u64 = 0x20;
const FUNCTION_AWAITS: u64 = 0x30;
const FUNCTION_OWNER: u64 = 0x38;
const FUNCTION_RESULT: u64 = 0x40;

struct Game {
    image: Vec<u8>,
    heap: Vec<u8>,
    thread: Vec<u8>,
    regions: Vec<Region>,
}

impl Source for Game {
    fn regions(&self) -> &[Region] {
        &self.regions
    }
    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let (start, bytes) = match address {
            THREAD.. => (THREAD, &self.thread),
            HEAP.. => (HEAP, &self.heap),
            _ => (BASE, &self.image),
        };
        address
            .checked_sub(start)
            .and_then(|at| bytes.get(at as usize..)?.get(..into.len()))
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

/// Builds the game piece by piece.
struct Builder {
    style: Style,
    code: Blob,
    tables: Blob,
    data: Blob,
    heap: Vec<u8>,
    used: [usize; 3],
}

type Asm<'a> = &'a dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>;

impl Builder {
    fn new(style: Style) -> Self {
        Self {
            style,
            code: Blob::code(section_rva(0), 0x1000),
            tables: Blob::data(section_rva(1), 0x1000),
            data: Blob::data(section_rva(2), 0x1000),
            heap: vec![0; HEAP_LEN + style.far * 0x1000],
            used: [0, 0x40, 0x100],
        }
    }

    /// A function made of these instructions and a return.
    fn function(&mut self, body: Asm<'_>) -> u64 {
        let at = self.used[0];
        let mut a = CodeAssembler::new(64).unwrap();
        body(&mut a).unwrap();
        a.ret().unwrap();
        let address = BASE + u64::from(self.code.rva) + at as u64;
        let bytes = a.assemble(address).unwrap();
        self.code.put(at, &bytes);
        self.used[0] = (at + bytes.len()).next_multiple_of(16);
        address
    }

    /// A class table with these functions.
    fn table(&mut self, functions: &[u64]) -> u64 {
        let at = self.used[1];
        for (i, function) in functions.iter().enumerate() {
            self.tables.put_u64(at + i * 8, *function);
        }
        self.used[1] = at + functions.len() * 8 + 8;
        BASE + u64::from(self.tables.rva) + at as u64
    }

    fn space(&mut self, len: usize) -> u64 {
        let at = self.used[2];
        self.used[2] = (at + len).next_multiple_of(16) + 16;
        HEAP + at as u64
    }

    fn put(&mut self, address: u64, bytes: &[u8]) {
        let at = (address - HEAP) as usize;
        self.heap[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn put_u64(&mut self, address: u64, value: u64) {
        self.put(address, &value.to_le_bytes());
    }

    fn put_u32(&mut self, address: u64, value: u32) {
        self.put(address, &value.to_le_bytes());
    }

    /// What stands for a name in a record.
    fn name(&mut self, text: &str) -> u64 {
        // What stands before a text may look like a letter.
        let at = self.space(text.len() + 2) + 1;
        if self.style.texts {
            self.put(at - 1, b"!");
            self.put(at, text.as_bytes());
        }
        if self.style.hashed {
            text.bytes().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
            })
        } else {
            at
        }
    }

    fn list(&mut self, at: u64, elements: &[u64]) {
        if elements.is_empty() {
            return;
        }
        let (count, room) = (elements.len() as u64, elements.len() as u64 + 2);
        let first = self.space(room as usize * 8);
        for (i, element) in elements.iter().enumerate() {
            self.put_u64(first + i as u64 * 8, *element);
        }
        self.put_u64(at, first);
        match self.style.list {
            Shape::RoomCount => self.put_u64(at + 8, count << 32 | room),
            Shape::CountRoom => self.put_u64(at + 8, room << 32 | count),
            Shape::Ends => {
                self.put_u64(at + 8, first + count * 8);
                self.put_u64(at + 16, first + room * 8);
            }
        }
    }
}

/// `lea register, [rip + the distance to address]`.
fn load_address(register: Register, address: u64) -> Instruction {
    let place = MemoryOperand::with_base_displ(Register::RIP, address as i64);
    Instruction::with2(Op::Lea_r64_m, register, place).unwrap()
}

/// The addresses that the tests compare with.
struct Key {
    fighter: u64,
    lamp: u64,
    get_armor: u64,
    /// The class table of a type that no object in memory has.
    ghosts: u64,
}

/// Builds the game.
fn game(style: Style) -> (Game, Key) {
    let mut b = Builder::new(style);

    // Kinds of value. The first virtual function destroys them. Types and lists have
    // their name and size in memory, and plain kinds work them out.
    let destroy = b.function(&|a| a.mov(qword_ptr(rcx), 0));
    let name = b.function(&|a| a.mov(rax, qword_ptr(rcx + TYPE_NAME)));
    let size = b.function(&|a| a.mov(eax, dword_ptr(rcx + TYPE_SIZE)));
    let of_types = b.table(&[destroy, name, size]);
    let plain = |b: &mut Builder, text: &str, len: u32| {
        let own_name = b.name(text);
        let name = b.function(&|a| a.mov(rax, own_name));
        let size = b.function(&|a| a.mov(eax, len));
        let table = b.table(&[destroy, name, size]);
        let at = b.space(0x40);
        b.put_u64(at, table);
        at
    };
    let whole = plain(&mut b, "Uint32", 4);
    // This one does not say how large it is.
    let decimal = plain(&mut b, "Float", 0);
    let truth = plain(&mut b, "Bool", 1);
    let handle = plain(&mut b, "handle:Lungs", 8);
    let mut before = 0;
    let mut new_type = |b: &mut Builder, text: &str, size: u32, parent: u64| {
        let at = b.space(0x60);
        b.put_u64(at + TYPE_BEFORE, before);
        before = at;
        b.put_u64(at, of_types);
        b.put_u32(at + TYPE_SIZE, size);
        let name = b.name(text);
        b.put_u64(at + TYPE_NAME, name);
        b.put_u64(at + TYPE_PARENT, parent);
        at
    };
    let place = new_type(&mut b, "Place", 8, 0);
    let thing = new_type(&mut b, "Thing", 0x18, 0);
    let fighter = new_type(&mut b, "Fighter", 0x50, thing);
    // Nothing but its name, and no object of its own.
    let opening = new_type(&mut b, "Opening", 0x18, thing);
    let door = new_type(&mut b, "Door", 0x28, opening);
    let ghost = new_type(&mut b, "Ghost", 0x20, thing);
    let script = new_type(&mut b, "Script", 0x28, thing);
    let lamp = new_type(&mut b, "Lamp", 0x28, script);
    let places = new_type(&mut b, "array:Place", 0x10, 0);
    b.put_u64(places + TYPE_FIELDS, place);
    // A reference has other things where a type has the size of its objects.
    let reference = new_type(&mut b, "handle:Door", 0x2500_0000, 0);
    let size = b.function(&|a| a.mov(eax, 8));
    let of_references = b.table(&[destroy, name, size]);
    b.put_u64(reference, of_references);

    let field = |b: &mut Builder, owner: u64, i: usize, (text, offset, kind, flags)| {
        let at = b.space(0x28);
        let name = b.name(text);
        b.put_u64(at, name);
        b.put_u32(at + FIELD_OFFSET, offset);
        b.put_u32(at + FIELD_FLAGS, flags);
        b.put_u64(at + FIELD_OWNER, owner);
        b.put_u64(at + FIELD_KIND, kind);
        b.put_u32(at + FIELD_NUMBER, i as u32 + 1);
        at
    };
    let shades: Vec<String> = (0..20).map(|i| format!("shade{i}")).collect();
    let shades: Vec<(&str, u32, u64, u32)> = (0..)
        .zip(&shades)
        .map(|(i, name)| (name.as_str(), i * 4, whole, 1 | APART))
        .collect();
    for (owner, fields) in [
        (place, vec![("x", 0, decimal, 1), ("y", 4, decimal, 1)]),
        (
            thing,
            vec![
                ("serial", 0x8, whole, 5),
                ("x", 0xC, decimal, 1),
                ("y", 0x10, decimal, 1),
            ],
        ),
        (
            fighter,
            vec![
                ("health", 0x18, decimal, 1),
                ("level", 0x1C, whole, 1),
                ("spot", 0x28, place, 1),
                ("bag", 0x40, places, 1),
            ],
        ),
        (
            door,
            vec![
                ("open", 0x18, truth, 1),
                ("lock", 0x1C, whole, 4),
                ("key", 0x20, whole, 1),
            ],
        ),
        (
            ghost,
            vec![("fear", 0x18, whole, 1), ("seen", 0x1C, truth, 1)],
        ),
        (lamp, shades),
    ] {
        let all = fields.into_iter().enumerate();
        let all: Vec<u64> = all.map(|(i, f)| field(&mut b, owner, i, f)).collect();
        b.list(owner + TYPE_FIELDS, &all);
    }

    // Functions for scripts, by number. Each moves the script on and writes its answer
    // where the script wants it.
    let answer = |a: &mut CodeAssembler| a.mov(dword_ptr(r8), eax);
    let next = |a: &mut CodeAssembler| a.inc(qword_ptr(rdx));
    let get_seven = b.function(&|a| {
        next(a)?;
        a.mov(eax, 7)?;
        answer(a)
    });
    let get_armor = b.function(&|a| {
        next(a)?;
        a.mov(eax, dword_ptr(rcx + 0x30))?;
        answer(a)
    });
    let set_armor = b.function(&|a| a.mov(dword_ptr(rcx + 0x30), 5));
    // Returns nothing when there are no lungs.
    let get_breath = b.function(&|a| {
        let mut none = a.create_label();
        next(a)?;
        a.xor(eax, eax)?;
        a.mov(rcx, qword_ptr(rcx + 0x38))?;
        a.test(rcx, rcx)?;
        a.je(none)?;
        a.mov(eax, dword_ptr(rcx + 0x18))?;
        a.set_label(&mut none)?;
        answer(a)
    });
    let is_marked = b.function(&|a| {
        next(a)?;
        a.test(byte_ptr(rcx + 0x34), 4)?;
        a.setne(al)?;
        a.mov(byte_ptr(r8), al)
    });
    let is_awake = b.function(&|a| {
        next(a)?;
        a.cmp(byte_ptr(rcx + 0x35), 0)?;
        a.setne(al)?;
        a.mov(byte_ptr(r8), al)
    });
    // Nothing without lungs, and otherwise worked out from what they hold.
    let get_breath_left = b.function(&|a| {
        let mut none = a.create_label();
        next(a)?;
        a.xor(eax, eax)?;
        a.mov(rcx, qword_ptr(rcx + 0x38))?;
        a.test(rcx, rcx)?;
        a.je(none)?;
        a.mov(eax, 0x5060_7080)?;
        a.sub(eax, dword_ptr(rcx + 0x1C))?;
        a.set_label(&mut none)?;
        answer(a)
    });
    // The armor times a factor, which is 1 for everybody.
    let get_full_armor = b.function(&|a| {
        next(a)?;
        a.movzx(edx, byte_ptr(rcx + 0x36))?;
        a.mov(eax, dword_ptr(rcx + 0x30))?;
        a.imul_2(eax, edx)?;
        answer(a)
    });
    // The armor, for those who may show it.
    let get_seen_armor = b.function(&|a| {
        next(a)?;
        a.xor(eax, eax)?;
        a.cmp(byte_ptr(rcx + 0x36), 0)?;
        a.cmovne(eax, dword_ptr(rcx + 0x30))?;
        answer(a)
    });
    // Holds the lungs while it looks at them, if there still are any.
    let has_lungs = b.function(&|a| {
        let mut none = a.create_label();
        next(a)?;
        a.xor(eax, eax)?;
        a.mov(r9, qword_ptr(rcx + 0x38))?;
        a.test(r9, r9)?;
        a.je(none)?;
        a.mov(edx, dword_ptr(r9))?;
        a.test(edx, edx)?;
        a.setne(al)?;
        a.lock().inc(dword_ptr(r9))?;
        a.set_label(&mut none)?;
        a.mov(byte_ptr(r8), al)
    });
    // Finds out once and remembers.
    let is_ready = b.function(&|a| {
        let mut known = a.create_label();
        next(a)?;
        a.movzx(eax, byte_ptr(rcx + 0x14))?;
        a.test(al, al)?;
        a.jne(known)?;
        a.mov(eax, 1)?;
        a.mov(byte_ptr(rcx + 0x14), al)?;
        a.set_label(&mut known)?;
        a.mov(byte_ptr(r8), al)
    });
    // The same in a way that is safe between threads.
    let get_enemy_number = b.function(&|a| {
        let mut known = a.create_label();
        next(a)?;
        a.mov(r9, qword_ptr(rcx + 0x20))?;
        a.mov(eax, dword_ptr(r9 + 0x1C))?;
        a.test(eax, eax)?;
        a.jne(known)?;
        a.mov(eax, 0x1234_5678)?;
        a.lock().or(dword_ptr(r9 + 0x1C), eax)?;
        a.set_label(&mut known)?;
        answer(a)
    });
    // Would tell about the enemy, but nobody uses that any more.
    let get_enemy_health = b.function(&|a| {
        let mut gone = a.create_label();
        next(a)?;
        a.mov(r9, qword_ptr(rcx + 0x20))?;
        a.xor(eax, eax)?;
        a.cmp(dword_ptr(r9), 0)?;
        a.je(gone)?;
        a.lock().inc(dword_ptr(r9))?;
        a.mov(eax, dword_ptr(r9 + 0x18))?;
        a.set_label(&mut gone)?;
        answer(a)
    });
    // Two lungs, unless there are none.
    let count_lungs = b.function(&|a| {
        next(a)?;
        a.mov(edx, 2)?;
        a.xor(eax, eax)?;
        a.cmp(qword_ptr(rcx + 0x38), 0)?;
        a.cmovne(eax, edx)?;
        answer(a)
    });
    let get_level_left = b.function(&|a| {
        next(a)?;
        a.mov(eax, 100)?;
        a.sub(eax, dword_ptr(rcx + 0x1C))?;
        answer(a)
    });
    let get_lungs = b.function(&|a| {
        next(a)?;
        a.mov(rax, qword_ptr(rcx + 0x38))?;
        // Counts who refers to them.
        a.inc(dword_ptr(rax))?;
        a.mov(qword_ptr(r8), rax)
    });
    let get_spot = b.function(&|a| {
        next(a)?;
        a.mov(eax, dword_ptr(rcx + 0x28))?;
        answer(a)?;
        a.mov(eax, dword_ptr(rcx + 0x2C))?;
        a.mov(dword_ptr(r8 + 4), eax)
    });
    let natives = [
        get_seven,
        get_armor,
        set_armor,
        get_breath,
        is_marked,
        get_level_left,
        get_lungs,
        get_spot,
        is_awake,
        get_breath_left,
        count_lungs,
        get_full_armor,
        has_lungs,
        get_seen_armor,
        is_ready,
        get_enemy_health,
        get_enemy_number,
    ];
    for (i, native) in (1..).zip(natives) {
        b.data.put_u64(0x100 + i * 8, native);
    }
    let start_event = b.function(&|a| next(a));
    for i in 0..EVENTS {
        b.data.put_u64(0x100 + (100 + i * 4) * 8, start_event);
    }
    let function =
        |b: &mut Builder, owner, (text, number, result, takes): (&str, u32, u64, u64)| {
            let at = b.space(0x50);
            let name = b.name(text);
            b.put_u64(at, name);
            b.put_u32(at + FUNCTION_NUMBER, number);
            if number % 8 == 4 {
                b.put_u64(at + FUNCTION_AWAITS, whole);
            }
            if text == "OnUse" {
                let kept = field(b, 0, 0, ("i", 0, whole, 0));
                b.list(at + FUNCTION_KEEPS, &[kept]);
            }
            if takes != 0 {
                let parameter = field(b, 0, 0, ("amount", 0, takes, 0));
                b.list(at + FUNCTION_TAKES, &[parameter]);
            }
            if result != 0 {
                let result = field(b, 0, 0, ("", 0, result, 0));
                b.put_u64(at + FUNCTION_RESULT, result);
            }
            b.put_u64(at + FUNCTION_OWNER, owner);
            at
        };
    // More functions than fields, on a list that is made in the same way. Their numbers
    // differ like the places of fields do.
    let events: Vec<String> = (0..EVENTS).map(|i| format!("Event{i}")).collect();
    let events = (0..).zip(&events);
    let events = events.map(|(i, name)| (name.as_str(), 100 + i * 4, 0, 0));
    let of_things = [("GetSeven", 1, whole, 0), ("OnUse", 0, 0, 0)];
    for (owner, functions) in [
        (thing, of_things.into_iter().chain(events).collect()),
        (
            fighter,
            vec![
                ("GetArmor", 2, whole, 0),
                ("SetArmor", 3, 0, whole),
                ("GetBreath", 4, decimal, 0),
                ("IsMarked", 5, truth, 0),
                ("GetLevelLeft", 6, whole, 0),
                ("GetLungs", 7, handle, 0),
                ("GetSpot", 8, place, 0),
                ("IsAwake", 9, truth, 0),
                ("GetBreathLeft", 10, whole, 0),
                ("CountLungs", 11, whole, 0),
                ("GetFullArmor", 12, whole, 0),
                ("HasLungs", 13, truth, 0),
                ("GetSeenArmor", 14, whole, 0),
                ("IsReady", 15, truth, 0),
                ("GetEnemyHealth", 16, whole, 0),
                ("GetEnemyNumber", 17, whole, 0),
            ],
        ),
    ] {
        let all = functions.into_iter();
        let all: Vec<u64> = all.map(|f| function(&mut b, owner, f)).collect();
        b.list(owner + TYPE_FUNCTIONS, &all);
    }

    // The objects. Their first virtual function is something else, the second tells the
    // type of the class, and the third that of the object.
    let nothing = b.function(&|a| a.xor(eax, eax));
    let class = |b: &mut Builder, of: u64| {
        let native = b.function(&|a| a.mov(rax, of));
        b.table(&[nothing, native, native])
    };
    let things = class(&mut b, thing);
    let fighters = class(&mut b, fighter);
    let doors = class(&mut b, door);
    let native = b.function(&|a| a.mov(rax, script));
    let own = b.function(&|a| {
        a.mov(rax, qword_ptr(rcx + 0x18))?;
        a.mov(rax, qword_ptr(rax))
    });
    let scripts = b.table(&[nothing, native, own]);
    // No object of these two is in memory: only the code that makes them knows the table.
    let native = b.function(&|a| a.mov(rax, ghost));
    let ghosts = b.table(&[nothing, native, native]);
    b.function(&|a| {
        a.add_instruction(load_address(Register::RAX, ghosts))?;
        a.mov(qword_ptr(rcx), rax)
    });
    let native = b.function(&|a| a.mov(rax, reference));
    let references = b.table(&[nothing, native, native]);
    b.function(&|a| {
        a.add_instruction(load_address(Register::R9, references))?;
        a.mov(qword_ptr(rcx), r9)
    });
    // What the script system knows of a class stands on a page of its own.
    let lamp_script = HEAP + HEAP_LEN as u64 - 0x1000;
    b.put_u64(lamp_script, lamp);
    let mut first_fighter = 0;
    let mut first_lamp = 0;
    for i in 0..24u32 {
        let table = [things, fighters, doors, scripts][i as usize % 4];
        let at = b.space(0x50);
        b.put_u64(at, table);
        b.put_u32(at + 0x8, 9_000 + i);
        b.put(at + 0xC, &(i as f32 * 1.5).to_le_bytes());
        if table == fighters {
            first_fighter = if i == 1 { at } else { first_fighter };
            let lungs = b.space(0x20);
            b.put_u32(lungs, 1 + i);
            b.put(lungs + 0x18, &(20.5 + i as f32).to_le_bytes());
            b.put_u32(lungs + 0x1C, 30 + i);
            b.put(at + 0x18, &(87.0 - i as f32).to_le_bytes());
            b.put_u32(at + 0x1C, 3 + i);
            b.put_u32(at + 0x28, 0x4000_0000 + i);
            b.put_u32(at + 0x2C, 0x4100_0000 + i);
            b.put_u32(at + 0x30, 40 + i);
            b.put(at + 0x34, &[i as u8, u8::from(i % 8 == 1), 1]);
            b.put_u64(at + 0x38, lungs);
            b.put(at + 0x14, &[u8::from(i % 8 == 1)]);
            let enemy = b.space(0x20);
            b.put_u32(enemy + 0x18, 70 + i);
            b.put_u32(enemy + 0x1C, 900 + i);
            b.put_u64(at + 0x20, enemy);
        }
        if table == scripts {
            first_lamp = if i == 3 { at } else { first_lamp };
            let block = b.space(0x60);
            b.put_u64(at + 0x18, lamp_script);
            b.put_u64(at + 0x20, block);
        }
    }
    for i in 0..style.far {
        let at = HEAP + (HEAP_LEN + i * 0x1000) as u64;
        b.put_u64(at, scripts);
        b.put_u64(at + 0x18, lamp_script);
    }
    assert!(HEAP + (b.used[2] as u64) < lamp_script);

    let image = PeBuilder::new()
        .section(".text", SCN_CODE, b.code.bytes)
        .section(".rdata", SCN_RDATA, b.tables.bytes)
        .section(".data", SCN_DATA, b.data.bytes)
        .build_mapped();
    let mut regions = Vec::new();
    let mut region = |start: u64, end: u64, writable, executable, private| {
        regions.push(Region {
            start,
            len: end - start,
            writable,
            executable,
            private,
        });
    };
    let section = |i| BASE + u64::from(section_rva(i));
    region(BASE, section(0), false, false, false);
    region(section(0), section(1), false, true, false);
    region(section(1), section(2), false, false, false);
    let end = BASE + image.len() as u64;
    region(section(2), end, true, false, false);
    region(HEAP, HEAP + b.heap.len() as u64, true, false, true);
    region(THREAD, THREAD + 0x2000, true, false, true);
    let game = Game {
        image,
        heap: b.heap,
        thread: vec![0; 0x2000],
        regions,
    };
    let key = Key {
        fighter: first_fighter,
        lamp: first_lamp,
        get_armor,
        ghosts,
    };
    (game, key)
}

fn read(style: Style) -> (TypeList, Key) {
    let (game, key) = game(style);
    let world = World::new(&game).unwrap();
    let list = find(&world, &|_| ()).unwrap_or_else(|e| panic!("{style:?}: {e}"));
    (list, key)
}

/// A type as text: its line, its size and its own fields.
fn describe(list: &TypeList, name: &str) -> String {
    let named = |(_, t): &(&u64, &sledgehammer_emu::frozen::types::Type)| t.name == name;
    let (at, found) = list.types.iter().find(named).expect("a type");
    let line: Vec<&str> = list.line(*at).into_iter().map(|t| list.name(t)).collect();
    let field = |f: &Field| {
        let apart = if f.apart { "*" } else { "" };
        format!("{}@{:x}{apart}:{}", f.name, f.offset, list.name(f.kind))
    };
    let fields: Vec<String> = found.fields.iter().map(field).collect();
    format!("{} {:x} {}", line.join("<"), found.size, fields.join(" "))
}

fn function<'l>(list: &'l TypeList, name: &str) -> &'l Function {
    let found = list.functions.iter().find(|f| f.name == name);
    found.unwrap_or_else(|| panic!("no {name}"))
}

const STYLES: [Style; 3] = [
    STYLE,
    Style {
        list: Shape::CountRoom,
        hashed: false,
        ..STYLE
    },
    Style {
        list: Shape::Ends,
        ..STYLE
    },
];

#[test]
fn types_and_fields_are_found_however_they_are_laid_out() {
    for style in STYLES {
        let (list, key) = read(style);
        let ghost = list.tables.get(&key.ghosts).map(|of| list.name(*of));
        assert_eq!(ghost, Some("Ghost"));
        let names: Vec<&str> = list.types.values().map(|t| t.name.as_str()).collect();
        assert_eq!(names.len(), 8, "{style:?} {names:?}");
        for (name, wanted) in [
            ("Place", "Place 8 x@0:Float y@4:Float"),
            ("Thing", "Thing 18 serial@8:Uint32 x@c:Float y@10:Float"),
            (
                "Fighter",
                "Fighter<Thing 50 health@18:Float level@1c:Uint32 spot@28:Place \
                 bag@40:array:Place",
            ),
            (
                "Door",
                "Door<Opening<Thing 28 open@18:Bool lock@1c:Uint32 key@20:Uint32",
            ),
            ("Opening", "Opening<Thing 18 "),
            ("Ghost", "Ghost<Thing 20 fear@18:Uint32 seen@1c:Bool"),
            ("Script", "Script<Thing 28 "),
        ] {
            assert_eq!(describe(&list, name), wanted, "{style:?}");
        }
        let lamp = describe(&list, "Lamp");
        assert!(
            lamp.starts_with("Lamp<Script<Thing 28 shade0@0*:Uint32 shade1@4*:Uint32"),
            "{lamp}"
        );

        let layout = &list.layout;
        assert_eq!(layout.list, style.list);
        assert_eq!(
            (layout.type_function, layout.exact_type_function),
            (1, Some(2))
        );
        assert_eq!(
            (layout.fields, layout.type_name, layout.other_name),
            (TYPE_FIELDS, TYPE_NAME, None)
        );
        assert_eq!(
            (layout.size, layout.parent),
            (Some(TYPE_SIZE), Some(TYPE_PARENT))
        );
        assert_eq!(
            (layout.field_name, layout.field_offset),
            (0, FIELD_OFFSET),
            "{style:?}"
        );
        assert_eq!(
            (layout.field_owner, layout.field_kind),
            (FIELD_OWNER, FIELD_KIND)
        );
        assert_eq!(layout.field_apart, Some(FIELD_FLAGS * 8 + 3));
    }
}

#[test]
fn kinds_tell_their_name_and_size_and_what_they_hold() {
    let (list, _) = read(STYLE);
    let mut kinds: Vec<(&str, u32, &str)> = list
        .kinds
        .values()
        .map(|k| {
            let inner = k.inner.map_or("", |i| list.name(i));
            (k.name.as_str(), k.size, inner)
        })
        .collect();
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        [
            ("Bool", 1, ""),
            ("Float", 4, ""),
            ("Uint32", 4, ""),
            ("array:Place", 16, "Place"),
            ("handle:Door", 8, ""),
            ("handle:Lungs", 8, ""),
        ]
    );
}

#[test]
fn functions_have_their_names_and_their_native_code() {
    for style in STYLES {
        let (list, key) = read(style);
        assert_eq!(list.functions.len(), 58);
        assert_eq!(list.layout.functions, [TYPE_FUNCTIONS]);
        assert_eq!(list.layout.function_parameters, Some(FUNCTION_TAKES));
        assert_eq!(list.layout.function_result, Some(FUNCTION_RESULT));
        assert_eq!(
            list.layout.function_code,
            Some(Code::Number(FUNCTION_NUMBER, vec![NATIVES]))
        );
        let armor = function(&list, "GetArmor");
        assert_eq!(armor.code, Some(key.get_armor));
        assert_eq!(armor.result.map(|kind| list.name(kind)), Some("Uint32"));
        assert_eq!(list.name(armor.owner), "Fighter");
        let set = function(&list, "SetArmor");
        let takes: Vec<(&str, &str)> = set
            .parameters
            .iter()
            .map(|(name, kind)| (name.as_str(), list.name(*kind)))
            .collect();
        assert_eq!(takes, [("amount", "Uint32")]);
        assert_eq!((set.result, set.code.is_some()), (None, true));
        assert_eq!(function(&list, "OnUse").code, None);
    }
}

#[test]
fn members_that_only_functions_name_are_found() {
    let (list, _) = read(STYLE);
    let member = |name: &str| function(&list, name).member.clone();
    let wanted = |through: &[u32], offset, len, exact| {
        Some(Member {
            through: through.to_vec(),
            offset,
            len,
            exact,
            objects: 6,
        })
    };
    assert_eq!(member("GetArmor"), wanted(&[], 0x30, 4, true));
    assert_eq!(member("GetBreath"), wanted(&[0x38], 0x18, 4, true));
    assert_eq!(member("GetLungs"), wanted(&[], 0x38, 8, true));
    assert_eq!(member("GetSpot"), wanted(&[], 0x28, 8, true));
    assert_eq!(member("IsMarked"), wanted(&[], 0x34, 1, false));
    assert_eq!(member("IsAwake"), wanted(&[], 0x35, 1, true));
    assert_eq!(member("GetBreathLeft"), wanted(&[0x38], 0x1C, 4, false));
    assert_eq!(member("GetLevelLeft"), wanted(&[], 0x1C, 4, false));
    assert_eq!(member("GetFullArmor"), wanted(&[], 0x30, 4, false));
    assert_eq!(member("GetSeenArmor"), wanted(&[], 0x30, 4, true));
    assert_eq!(member("IsReady"), wanted(&[], 0x14, 1, false));
    assert_eq!(member("GetEnemyHealth"), None);
    assert_eq!(member("GetEnemyNumber"), wanted(&[0x20], 0x1C, 4, false));
    assert_eq!(member("HasLungs"), wanted(&[], 0x38, 8, false));
    assert_eq!(member("GetSeven"), None);
    assert_eq!(member("CountLungs"), None);
    assert_eq!(member("SetArmor"), None, "it was not called");
}

#[test]
fn an_address_is_named() {
    let (list, key) = read(STYLE);
    let name = |address: u64| {
        let place = list.place(address)?;
        let kind = place.kind.map(|kind| list.name(kind));
        Some((
            list.name(place.of),
            place.offset,
            place.name.unwrap_or_default(),
            kind.unwrap_or_default(),
        ))
    };
    let fighter = key.fighter;
    for (offset, text, kind) in [
        (0x18, "health", "Float"),
        (0x8, "serial", "Uint32"),
        (0x2C, "spot.y", "Float"),
        (0x30, "GetArmor()", ""),
        (0x34, "IsMarked()", ""),
        (0x37, "", ""),
    ] {
        let place = name(fighter + u64::from(offset));
        assert_eq!(place, Some(("Fighter", offset, text.to_owned(), kind)));
    }
    // What a script's object keeps in a block of its own is not in the object.
    let serial = Some(("Lamp", 8, "serial".to_owned(), "Uint32"));
    assert_eq!(name(key.lamp + 8), serial);
    assert_eq!(name(fighter + 0x50), None);
    assert_eq!(name(THREAD), None);
}

#[test]
fn looking_at_every_object_does_not_hold_all_of_memory() {
    let far = 2_000;
    let (game, _) = game(Style { far, ..STYLE });
    let world = World::new(&game).unwrap();
    let list = find(&world, &|_| ()).unwrap();
    assert_eq!(list.objects.len(), 24 + far);
    assert!(world.bytes_held() < 0x4_0000, "{}", world.bytes_held());
}

#[test]
fn a_game_whose_records_have_no_names_has_no_list() {
    let (game, _) = game(Style {
        texts: false,
        ..STYLE
    });
    let world = World::new(&game).unwrap();
    let error = find(&world, &|_| ()).unwrap_err();
    assert!(error.contains("no names"), "{error}");
}
