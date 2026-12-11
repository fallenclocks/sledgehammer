// Ported from fable-ext: crates/fablex-addrlib/src/mockworld.rs @ f52db8f
//! A tiny synthetic "game" with RTTI and fields (feature `test-support`): a PE image with
//! MSVC RTTI classes, functions that read fields, an anchor table that describes them,
//! and a heap with live objects. Frameworks use it to test object explorers and field
//! accessors without a real game.
//!
//! Classes (readable names): `game::Actor`, `game::Character : Actor`,
//! `game::PlayerCharacter : Character`, and `Inventory`. The image contains no game code:
//! every byte is hand-placed here.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::anchor::AnchorTable;
use crate::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

/// Where the mock heap starts.
pub const HEAP_BASE: u64 = 0x2_0000_0000;
const HEAP_SIZE: usize = 0x1000;

/// Address of the player object in the mock heap.
pub const PLAYER_ADDRESS: u64 = HEAP_BASE;
/// Address of the player's inventory object.
pub const INVENTORY_ADDRESS: u64 = HEAP_BASE + 0x400;
/// Address of a non-player character.
pub const NPC_ADDRESS: u64 = HEAP_BASE + 0x800;

/// Decorated names of the mock classes.
pub const ACTOR: &str = ".?AVActor@game@@";
/// `game::Character`.
pub const CHARACTER: &str = ".?AVCharacter@game@@";
/// `game::PlayerCharacter`.
pub const PLAYER: &str = ".?AVPlayerCharacter@game@@";
/// `Inventory`.
pub const INVENTORY: &str = ".?AVInventory@@";

/// Field offsets of one mock build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockOffsets {
    /// `actor.position_x` (f32, disp8).
    pub position_x: u32,
    /// `character.health` (f32).
    pub health: u32,
    /// `character.max_health` (f32).
    pub max_health: u32,
    /// `player.gold` (i32).
    pub gold: u32,
    /// `player.inventory` (ptr).
    pub inventory: u32,
    /// `inventory.count` (u32, disp8).
    pub count: u32,
}

impl MockOffsets {
    /// Offsets for a build whose larger fields moved by `field_shift` bytes.
    #[must_use]
    pub const fn shifted(field_shift: u32) -> Self {
        Self {
            position_x: 0x10,
            health: 0x130 + field_shift,
            max_health: 0x134 + field_shift,
            gold: 0x1A0 + field_shift,
            inventory: 0x1A8 + field_shift,
            count: 0x08,
        }
    }
}

/// One mock game build plus its live heap.
#[derive(Debug)]
pub struct MockWorld {
    builder: PeBuilder,
    /// Field offsets on this build.
    pub offsets: MockOffsets,
    mapped: Mutex<Vec<u8>>,
    heap: Mutex<Vec<u8>>,
    data_range: (u32, u32),
}

fn put_disp32(blob: &mut Blob, at: usize, prefix: &[u8], insn: &[u8], disp: u32) -> usize {
    blob.put(at, prefix);
    blob.put(at + prefix.len(), insn);
    blob.put_u32(at + prefix.len() + insn.len(), disp);
    blob.put(at + prefix.len() + insn.len() + 4, &[0xC3]);
    at
}

impl MockWorld {
    /// Builds the image with code moved by `code_shift` bytes and the larger fields moved
    /// by `field_shift` bytes (simulating a patch), and fills the heap.
    #[must_use]
    pub fn new(code_shift: usize, field_shift: u32) -> Self {
        let offsets = MockOffsets::shifted(field_shift);
        let mut text = Blob::code(section_rva(0), 0x1000);
        let mut rdata = Blob::data(section_rva(1), 0x1000);
        let mut data = Blob::data(section_rva(2), 0x200);
        let s = code_shift;

        // Functions. Each starts with distinct bytes so its pattern stays unique.
        let dtor = text.put(0x100 + s, &[0x48, 0x89, 0x5C, 0x24, 0x08, 0xC3]);
        let get_pos = text.put(0x140 + s, &[0x48, 0x83, 0xEC, 0x18, 0xF3, 0x0F, 0x10, 0x41]);
        text.put(0x148 + s, &[offsets.position_x as u8, 0xC3]);
        put_disp32(
            &mut text,
            0x200 + s,
            &[0x48, 0x83, 0xEC, 0x28],
            &[0xF3, 0x0F, 0x10, 0x81],
            offsets.health,
        );
        put_disp32(
            &mut text,
            0x240 + s,
            &[0x48, 0x83, 0xEC, 0x38],
            &[0xF3, 0x0F, 0x10, 0x81],
            offsets.max_health,
        );
        let apply_damage = text.put(0x280 + s, &[0x48, 0x89, 0x6C, 0x24, 0x10, 0x56, 0x57]);
        let damage_str = rdata.put_cstr(0x10, "ApplyDamage");
        text.put_lea_rcx(0x288 + s, damage_str);
        put_disp32(
            &mut text,
            0x300 + s,
            &[0x40, 0x57, 0x48, 0x83, 0xEC, 0x20],
            &[0x8B, 0x81],
            offsets.gold,
        );
        put_disp32(
            &mut text,
            0x340 + s,
            &[0x40, 0x56, 0x48, 0x83, 0xEC, 0x20],
            &[0x48, 0x8B, 0x81],
            offsets.inventory,
        );
        text.put(
            0x380 + s,
            &[
                0x40,
                0x55,
                0x48,
                0x83,
                0xEC,
                0x20,
                0x8B,
                0x41,
                offsets.count as u8,
                0xC3,
            ],
        );
        let inv_dtor = text.put(0x3C0 + s, &[0x48, 0x89, 0x74, 0x24, 0x18, 0xC3]);
        // world.player_singleton is read by `sub rsp, 28h; mov rax, [rip+disp32]`.
        let singleton = data.rva + 0x40;
        text.put(0x400 + s, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_mov_rax_rip(0x404 + s, singleton);

        // RTTI: type descriptors, hierarchies, base class descriptors, locators, vtables.
        let classes: [(&str, &[usize], Vec<u32>); 4] = [
            (ACTOR, &[], vec![dtor, get_pos]),
            (CHARACTER, &[0], vec![dtor, get_pos, apply_damage]),
            (PLAYER, &[1, 0], vec![dtor, get_pos, apply_damage]),
            (INVENTORY, &[], vec![inv_dtor]),
        ];
        let td: Vec<u32> = classes
            .iter()
            .enumerate()
            .map(|(i, (name, ..))| {
                let at = 0x100 + i * 0x40;
                rdata.put_u64(at, 0);
                rdata.put_u64(at + 8, 0);
                rdata.put_cstr(at + 16, name);
                rdata.rva + at as u32
            })
            .collect();
        let bcd: Vec<u32> = td
            .iter()
            .enumerate()
            .map(|(i, &t)| {
                let at = 0x700 + i * 0x20;
                rdata.put_u32(at, t);
                rdata.rva + at as u32
            })
            .collect();
        let mut vtables = Vec::new();
        for (i, (_, bases, methods)) in classes.iter().enumerate() {
            let chd_at = 0x400 + i * 0x40;
            let chd = rdata.rva + chd_at as u32;
            rdata.put_u32(chd_at + 8, 1 + bases.len() as u32);
            rdata.put_u32(chd_at + 12, chd + 0x10);
            rdata.put_u32(chd_at + 0x10, bcd[i]);
            for (k, &b) in bases.iter().enumerate() {
                rdata.put_u32(chd_at + 0x14 + k * 4, bcd[b]);
            }
            let col_at = 0x900 + i * 0x20;
            let col = rdata.rva + col_at as u32;
            rdata.put_u32(col_at, 1);
            rdata.put_u32(col_at + 12, td[i]);
            rdata.put_u32(col_at + 16, chd);
            rdata.put_u32(col_at + 20, col);
            let vt_at = 0xA00 + i * 0x80;
            rdata.put_u64(vt_at, DEFAULT_IMAGE_BASE + u64::from(col));
            for (k, &m) in methods.iter().enumerate() {
                rdata.put_u64(vt_at + 8 + k * 8, DEFAULT_IMAGE_BASE + u64::from(m));
            }
            vtables.push(DEFAULT_IMAGE_BASE + u64::from(rdata.rva) + vt_at as u64 + 8);
        }

        data.put_u64(0x40, PLAYER_ADDRESS);
        let data_range = (data.rva, data.rva + data.bytes.len() as u32);
        let builder = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".data", SCN_DATA, data.bytes);

        let mut heap = vec![0u8; HEAP_SIZE];
        let mut put = |at: u64, bytes: &[u8]| {
            let at = (at - HEAP_BASE) as usize;
            heap[at..at + bytes.len()].copy_from_slice(bytes);
        };
        // Player.
        put(PLAYER_ADDRESS, &vtables[2].to_le_bytes());
        put(
            PLAYER_ADDRESS + u64::from(offsets.position_x),
            &12.5f32.to_le_bytes(),
        );
        put(
            PLAYER_ADDRESS + u64::from(offsets.health),
            &100.0f32.to_le_bytes(),
        );
        put(
            PLAYER_ADDRESS + u64::from(offsets.max_health),
            &100.0f32.to_le_bytes(),
        );
        put(
            PLAYER_ADDRESS + u64::from(offsets.gold),
            &250i32.to_le_bytes(),
        );
        put(
            PLAYER_ADDRESS + u64::from(offsets.inventory),
            &INVENTORY_ADDRESS.to_le_bytes(),
        );
        // Inventory.
        put(INVENTORY_ADDRESS, &vtables[3].to_le_bytes());
        put(
            INVENTORY_ADDRESS + u64::from(offsets.count),
            &3u32.to_le_bytes(),
        );
        // A villager.
        put(NPC_ADDRESS, &vtables[1].to_le_bytes());
        put(
            NPC_ADDRESS + u64::from(offsets.position_x),
            &(-4.0f32).to_le_bytes(),
        );
        put(
            NPC_ADDRESS + u64::from(offsets.health),
            &40.0f32.to_le_bytes(),
        );
        put(
            NPC_ADDRESS + u64::from(offsets.max_health),
            &60.0f32.to_le_bytes(),
        );

        let mapped = builder.build_mapped();
        Self {
            builder,
            offsets,
            mapped: Mutex::new(mapped),
            heap: Mutex::new(heap),
            data_range,
        }
    }

    /// The image as an EXE file would hold it.
    #[must_use]
    pub fn image_file(&self) -> Vec<u8> {
        self.builder.build_file()
    }

    /// The image as the loader maps it at [`DEFAULT_IMAGE_BASE`] (with current `.data`).
    #[must_use]
    pub fn image_mapped(&self) -> Vec<u8> {
        self.mapped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Load base of the mapped image.
    #[must_use]
    pub const fn load_base(&self) -> u64 {
        DEFAULT_IMAGE_BASE
    }

    /// Objects the mock knows, by decorated class name.
    #[must_use]
    pub fn instances(&self) -> BTreeMap<String, Vec<u64>> {
        BTreeMap::from([
            (PLAYER.to_owned(), vec![PLAYER_ADDRESS]),
            (CHARACTER.to_owned(), vec![NPC_ADDRESS]),
            (INVENTORY.to_owned(), vec![INVENTORY_ADDRESS]),
        ])
    }

    /// The anchor table describing every mock build (signatures only, no stored offsets).
    #[must_use]
    pub fn table() -> AnchorTable {
        let field = |pattern: &str, offset: i32, disp_at: u8, size: u8| {
            serde_json::json!({
                "kind": "field_offset",
                "signatures": [{
                    "kind": "field_disp", "pattern": pattern, "offset": offset,
                    "disp_at": disp_at, "size": size
                }]
            })
        };
        let json = serde_json::json!({
            "revision": 1,
            "builds": {},
            "anchors": {
                "character.apply_damage": {
                    "kind": "function",
                    "signatures": [
                        { "kind": "vtable_slot", "type_name": CHARACTER, "slot": 2 },
                        { "kind": "string_ref", "string": "ApplyDamage", "offset": -8 }
                    ]
                },
                "world.player_singleton": {
                    "kind": "data",
                    "signatures": [{
                        "kind": "pattern", "pattern": "48 83 EC 28 48 8B 05", "offset": 4,
                        "rip": { "disp_at": 3, "insn_len": 7 }
                    }]
                },
                "actor.position_x": field("48 83 EC 18 F3 0F 10 41 ??", 4, 4, 1),
                "character.health": field("48 83 EC 28 F3 0F 10 81 ?? ?? ?? ??", 4, 4, 4),
                "character.max_health": field("48 83 EC 38 F3 0F 10 81 ?? ?? ?? ??", 4, 4, 4),
                "player.gold": field("40 57 48 83 EC 20 8B 81 ?? ?? ?? ??", 6, 2, 4),
                "player.inventory": field("40 56 48 83 EC 20 48 8B 81 ?? ?? ?? ??", 6, 3, 4),
                "inventory.count": field("40 55 48 83 EC 20 8B 41 ??", 6, 2, 1),
            },
        });
        let table: AnchorTable = serde_json::from_value(json).expect("mock table parses");
        table.validate().expect("mock table is valid");
        table
    }
}

impl MockWorld {
    /// Reads `out.len()` bytes at `address` from the heap or the mapped image.
    ///
    /// # Errors
    /// When the range is not mock memory.
    pub fn read(&self, address: u64, out: &mut [u8]) -> Result<(), String> {
        let len = out.len() as u64;
        let fail = || {
            Err(format!(
                "0x{address:X}: no readable memory in the mock game"
            ))
        };
        if address >= HEAP_BASE && address + len <= HEAP_BASE + HEAP_SIZE as u64 {
            let heap = self.heap.lock().unwrap_or_else(|e| e.into_inner());
            let at = (address - HEAP_BASE) as usize;
            out.copy_from_slice(&heap[at..at + out.len()]);
            return Ok(());
        }
        let mapped = self.mapped.lock().unwrap_or_else(|e| e.into_inner());
        let end = DEFAULT_IMAGE_BASE + mapped.len() as u64;
        if address >= DEFAULT_IMAGE_BASE && address + len <= end {
            let at = (address - DEFAULT_IMAGE_BASE) as usize;
            out.copy_from_slice(&mapped[at..at + out.len()]);
            return Ok(());
        }
        fail()
    }

    /// Writes `bytes` at `address` in the heap or the image's writable data.
    ///
    /// # Errors
    /// When the range is outside writable mock memory.
    pub fn write(&self, address: u64, bytes: &[u8]) -> Result<(), String> {
        let len = bytes.len() as u64;
        if address >= HEAP_BASE && address + len <= HEAP_BASE + HEAP_SIZE as u64 {
            let mut heap = self.heap.lock().unwrap_or_else(|e| e.into_inner());
            let at = (address - HEAP_BASE) as usize;
            heap[at..at + bytes.len()].copy_from_slice(bytes);
            return Ok(());
        }
        let (start, end) = (
            DEFAULT_IMAGE_BASE + u64::from(self.data_range.0),
            DEFAULT_IMAGE_BASE + u64::from(self.data_range.1),
        );
        if address >= start && address + len <= end {
            let mut mapped = self.mapped.lock().unwrap_or_else(|e| e.into_inner());
            let at = (address - DEFAULT_IMAGE_BASE) as usize;
            mapped[at..at + bytes.len()].copy_from_slice(bytes);
            return Ok(());
        }
        Err(format!(
            "0x{address:X}: refusing to write outside writable data in the mock game"
        ))
    }
}
