//! Registries read from descriptor objects in memory (N12 source 1), over a synthetic
//! process: a module with code, read-only data and data, and a heap behind it.

use std::collections::BTreeMap;

use sledgehammer_discover::live_registry::{
    find_objects, read_registries, ModuleMap, RegistryOptions, ValueKind,
};
use sledgehammer_discover::reflection_live::{BufferMemory, GuardedMemory, MemoryReadError};

const BASE: u64 = 0x1_4000_0000;
const MODULE: usize = 0x10000;
const HEAP: usize = 0x10000;
const CODE: (u32, u32) = (0x1000, 0x5000);
const RDATA: (u32, u32) = (0x5000, 0x8000);

/// A process image: module at [`BASE`], heap right after it.
struct Process {
    bytes: Vec<u8>,
    heap_used: usize,
    rdata_used: u32,
}

impl Process {
    fn new() -> Self {
        Self {
            bytes: vec![0u8; MODULE + HEAP],
            heap_used: 0x100,
            rdata_used: 0x100,
        }
    }

    fn put(&mut self, va: u64, data: &[u8]) {
        let at = usize::try_from(va - BASE).unwrap();
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }

    /// A NUL-terminated string in read-only data; returns its address.
    fn text(&mut self, s: &str) -> u64 {
        let va = BASE + u64::from(RDATA.0 + self.rdata_used);
        let mut data = s.as_bytes().to_vec();
        data.push(0);
        self.put(va, &data);
        self.rdata_used += u32::try_from(data.len()).unwrap().next_multiple_of(8);
        va
    }

    /// A vtable of `slots` code pointers in read-only data; returns its address.
    fn vtable(&mut self, slots: &[u32]) -> u64 {
        let va = BASE + u64::from(RDATA.0 + self.rdata_used);
        let data: Vec<u8> = slots
            .iter()
            .flat_map(|rva| (BASE + u64::from(*rva)).to_le_bytes())
            .collect();
        self.put(va, &data);
        self.rdata_used += u32::try_from(data.len()).unwrap();
        va
    }

    /// An object of `words` on the heap; returns its address.
    fn object(&mut self, words: &[u64]) -> u64 {
        let va = BASE + (MODULE + self.heap_used) as u64;
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.put(va, &data);
        self.heap_used += data.len() + 16; // a gap, as an allocator leaves
        va
    }

    fn memory(&self) -> BufferMemory<'_> {
        BufferMemory {
            base: usize::try_from(BASE).unwrap(),
            bytes: &self.bytes,
        }
    }

    fn regions() -> Vec<(u64, usize)> {
        vec![(BASE + MODULE as u64, HEAP)]
    }
}

fn map() -> ModuleMap {
    ModuleMap {
        base: BASE,
        size: MODULE as u64,
        code: vec![CODE],
        readonly: vec![RDATA],
        classes: BTreeMap::new(),
    }
}

fn code(rva: u32) -> u64 {
    BASE + u64::from(rva)
}

const COMMANDS: [(&str, u32); 6] = [
    ("heal", 0x1100),
    ("spawn_item", 0x1200),
    ("give_gold", 0x1300),
    ("teleport", 0x1400),
    ("set_weather", 0x1500),
    ("kill_all", 0x1600),
];

const FIELDS: [(&str, u64); 5] = [
    ("health", 0x280),
    ("max_health", 0x284),
    ("gold", 0x2A0),
    ("level", 0x2A8),
    ("position", 0x40),
];

/// Console commands `{vtable, name, category, handler, flags}` and reflected fields
/// `{vtable, name, offset, size}`.
fn process(classes: Option<&mut BTreeMap<u32, String>>) -> Process {
    let mut p = Process::new();
    let command_vt = p.vtable(&[0x1010, 0x1020, 0x1030]);
    let field_vt = p.vtable(&[0x1040, 0x1050]);
    if let Some(classes) = classes {
        classes.insert(
            u32::try_from(command_vt - BASE).unwrap(),
            "ConsoleCommand".into(),
        );
    }
    let category = p.text("gameplay");
    for (name, handler) in COMMANDS {
        let name = p.text(name);
        p.object(&[command_vt, name, category, code(handler), 1]);
    }
    for (name, offset) in FIELDS {
        let name = p.text(name);
        p.object(&[field_vt, name, offset, 4]);
    }
    // Noise: a pointer to read-only data that is not a vtable, and plain integers.
    let not_vt = p.text("just text");
    p.object(&[not_vt, 7, 8]);
    p
}

#[test]
fn live_descriptor_objects_are_grouped_by_class_and_read() {
    let mut classes = BTreeMap::new();
    let p = process(Some(&mut classes));
    let mut map = map();
    map.classes = classes;
    let scan = read_registries(
        &p.memory(),
        &Process::regions(),
        &map,
        &RegistryOptions::default(),
    );
    assert_eq!(scan.objects, COMMANDS.len() + FIELDS.len(), "{scan:#?}");
    assert_eq!(scan.vtables, 2);
    assert!(scan.rejected.is_empty(), "{:#?}", scan.rejected);
    assert_eq!(scan.groups.len(), 2);

    let commands = scan
        .groups
        .iter()
        .find(|g| g.value_kind == ValueKind::Function)
        .unwrap();
    assert_eq!(commands.class.as_deref(), Some("ConsoleCommand"));
    assert_eq!((commands.name_field, commands.value_field), (8, 24));
    assert_eq!(commands.grade, "registry_name");
    let got: BTreeMap<&str, u64> = commands
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.value))
        .collect();
    let want: BTreeMap<&str, u64> = COMMANDS
        .iter()
        .map(|(n, rva)| (*n, u64::from(*rva)))
        .collect();
    assert_eq!(got, want);

    let fields = scan
        .groups
        .iter()
        .find(|g| g.value_kind == ValueKind::Offset)
        .unwrap();
    assert_eq!(fields.class, None, "no RTTI for this vtable");
    assert_eq!((fields.name_field, fields.value_field), (8, 16));
    let got: BTreeMap<&str, u64> = fields
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.value))
        .collect();
    assert_eq!(got, FIELDS.into_iter().collect());
}

#[test]
fn objects_packed_side_by_side_are_read_only_to_the_next_one() {
    // An array of fields: past its four words, each object's row would show the next
    // object's name and offset, two more readings. No object reaches into the next.
    let mut p = Process::new();
    let vt = p.vtable(&[0x1040, 0x1050]);
    let mut words = Vec::new();
    for (name, offset) in FIELDS {
        let name = p.text(name);
        words.extend([vt, name, offset, 4]);
    }
    p.object(&words);
    let scan = read_registries(
        &p.memory(),
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    assert!(scan.rejected.is_empty(), "{:#?}", scan.rejected);
    assert_eq!(scan.groups.len(), 1, "{scan:#?}");
    assert_eq!(
        (scan.groups[0].name_field, scan.groups[0].value_field),
        (8, 16)
    );
    let got: BTreeMap<&str, u64> = scan.groups[0]
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.value))
        .collect();
    assert_eq!(got, FIELDS.into_iter().collect());
}

#[test]
fn a_group_smaller_than_the_minimum_is_not_read() {
    let p = process(None);
    let options = RegistryOptions {
        min_objects: 6,
        ..RegistryOptions::default()
    };
    let scan = read_registries(&p.memory(), &Process::regions(), &map(), &options);
    assert_eq!(scan.groups.len(), 1, "only the six commands: {scan:#?}");
    assert_eq!(scan.groups[0].entries.len(), 6);
}

#[test]
fn a_group_with_two_readings_is_rejected_not_guessed() {
    let mut p = Process::new();
    let vt = p.vtable(&[0x1010, 0x1020]);
    // Two code pointers that both differ between objects: which is the function?
    for (i, (name, handler)) in COMMANDS.iter().enumerate() {
        let name = p.text(name);
        p.object(&[vt, name, code(*handler), code(0x2000 + 0x10 * i as u32)]);
    }
    let scan = read_registries(
        &p.memory(),
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    assert!(scan.groups.is_empty(), "{scan:#?}");
    assert_eq!(
        scan.rejected[0].reason,
        "more than one field could be the function"
    );
}

#[test]
fn a_field_that_is_text_in_only_some_objects_is_not_the_name() {
    let mut p = Process::new();
    let vt = p.vtable(&[0x1010, 0x1020]);
    for (i, (name, handler)) in COMMANDS.iter().enumerate() {
        let name = if i == 3 { 0x1234 } else { p.text(name) };
        p.object(&[vt, name, code(*handler)]);
    }
    let scan = read_registries(
        &p.memory(),
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    assert!(scan.groups.is_empty(), "{scan:#?}");
    assert_eq!(
        scan.rejected[0].reason,
        "no field points to text in every object"
    );
}

#[test]
fn a_name_with_two_values_rejects_the_group() {
    let mut p = Process::new();
    let vt = p.vtable(&[0x1010, 0x1020]);
    let heal = p.text("heal");
    for (i, (name, handler)) in COMMANDS.iter().enumerate() {
        let name = if i == 0 { heal } else { p.text(name) };
        p.object(&[vt, name, code(*handler)]);
    }
    p.object(&[vt, heal, code(0x1700)]);
    let scan = read_registries(
        &p.memory(),
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    assert_eq!(
        scan.rejected[0].reason, "one name is paired with different values",
        "{scan:#?}"
    );
}

#[test]
fn copies_of_one_object_count_once() {
    let mut p = Process::new();
    let vt = p.vtable(&[0x1010, 0x1020]);
    for (name, handler) in COMMANDS {
        let name = p.text(name);
        // The same descriptor twice, as a scan buffer or a container copy would hold it.
        p.object(&[vt, name, code(handler)]);
        p.object(&[vt, name, code(handler)]);
    }
    let scan = read_registries(
        &p.memory(),
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    assert_eq!(scan.objects, 12);
    assert_eq!(scan.groups[0].entries.len(), 6, "{scan:#?}");
}

#[test]
fn the_object_scan_stops_at_its_limit_and_says_so() {
    let p = process(None);
    let options = RegistryOptions {
        max_objects: 3,
        ..RegistryOptions::default()
    };
    let (objects, truncated) = find_objects(&p.memory(), &Process::regions(), &map(), &options);
    assert!(truncated);
    assert_eq!(objects.values().map(Vec::len).sum::<usize>(), 3);
}

#[test]
fn a_page_that_went_away_hides_only_its_own_objects() {
    struct Holed<'a>(&'a dyn GuardedMemory, usize);
    impl GuardedMemory for Holed<'_> {
        fn read(&self, va: usize, out: &mut [u8]) -> Result<(), MemoryReadError> {
            if va < self.1 + 0x1000 && va + out.len() > self.1 {
                return Err(MemoryReadError::Unreadable { va, len: out.len() });
            }
            self.0.read(va, out)
        }
    }

    let p = process(None);
    let memory = p.memory();
    let (all, _) = find_objects(
        &memory,
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    let last = all.values().flatten().max().copied().unwrap();
    // The game freed a page behind the last object before the scan got there.
    let gone = usize::try_from(last).unwrap().next_multiple_of(0x1000) + 0x1000;
    let (found, _) = find_objects(
        &Holed(&memory, gone),
        &Process::regions(),
        &map(),
        &RegistryOptions::default(),
    );
    assert_eq!(found, all);
}
