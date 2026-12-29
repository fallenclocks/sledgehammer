// held2 names|world [name of the copy] [out.json]: the tools on data that holder2 holds. Lab only.
use std::collections::HashMap;
use sledgehammer_discover::living::{map::{map_with_members, About}, Looks, Moment};
use sledgehammer_discover::member_lists::{self, find, Held, Part};
use sledgehammer_emu::frozen::{Region, Source};
use sledgehammer_scan::{enumerate_classes, PeImage};

struct Copy { bytes: &'static [u8], regions: Vec<Region>, at: Vec<(u64, u64, usize)>, modules: Vec<u64>, sizes: Vec<u64>, looks: Vec<(u64, Vec<(u64, u64)>)>, kinds: Vec<u32> }
fn w(b: &[u8], at: u64) -> u64 { u64::from_le_bytes(b[at as usize..at as usize + 8].try_into().unwrap()) }
#[cfg(windows)]
fn open(name: &str) -> &'static [u8] {
    use windows_sys::Win32::System::Memory::*;
    let n: Vec<u16> = format!("Local\\{name}\0").encode_utf16().collect();
    unsafe { let h = OpenFileMappingW(FILE_MAP_READ, 0, n.as_ptr()); assert!(!h.is_null(), "no copy is held");
        let p = MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0).Value.cast::<u8>(); assert!(!p.is_null());
        assert_eq!(p.cast::<u64>().read(), 0x3259_504f_4348_53, "not ready"); let all = p.cast::<u64>().add(7).read(); std::slice::from_raw_parts(p, all as usize) }
}
#[cfg(not(windows))]
fn open(_: &str) -> &'static [u8] { panic!("windows only") }
impl Copy {
    fn new(bytes: &'static [u8]) -> Self {
        let (n, m, l, ra, ma, la) = (w(bytes, 8), w(bytes, 16), w(bytes, 24), w(bytes, 32), w(bytes, 40), w(bytes, 48));
        let (mut regions, mut at, mut kinds) = (vec![], vec![], vec![]);
        for i in 0..n { let r = ra + i * 32; let (a, len, off, tp) = (w(bytes, r), w(bytes, r + 8), w(bytes, r + 16), w(bytes, r + 24)); let (ty, pr) = (tp as u32, (tp >> 32) as u32 & 0xFF);
            if off == u64::MAX && pr & 0xF0 == 0 { continue; } // mapped or graphics memory
            if off != u64::MAX { at.push((a, len, off as usize)); }
            kinds.push(ty); regions.push(Region { start: a, len, writable: matches!(pr, 4 | 8 | 0x40 | 0x80), executable: pr & 0xF0 != 0, private: ty == 0x20000 }); }
        let modules = (0..m).map(|i| w(bytes, ma + i * 16)).collect(); let sizes = (0..m).map(|i| w(bytes, ma + i * 16 + 8)).collect();
        let looks = (0..l).map(|i| { let p = la + i * 24; let (ms, k, a) = (w(bytes, p), w(bytes, p + 8), w(bytes, p + 16)); (ms, (0..k).map(|j| (w(bytes, a + j * 16), w(bytes, a + j * 16 + 8))).collect()) }).collect();
        Self { bytes, regions, at, modules, sizes, looks, kinds }
    }
}
struct Seen<'c> { copy: &'c Copy, look: usize }
impl Source for Seen<'_> {
    fn regions(&self) -> &[Region] { &self.copy.regions }
    fn modules(&self) -> &[u64] { &self.copy.modules }
    fn thread(&self) -> u64 { 0 }
    fn read(&self, mut address: u64, mut into: &mut [u8]) -> bool {
        let changed = &self.copy.looks[self.look].1;
        while !into.is_empty() {
            let i = self.copy.at.partition_point(|r| r.0 <= address);
            let Some(&(start, len, off)) = i.checked_sub(1).map(|i| &self.copy.at[i]) else { return false };
            if address >= start + len { return false; }
            let n = into.len().min((start + len - address) as usize).min((4096 - address % 4096) as usize);
            let page = address & !4095;
            let from = changed.binary_search_by_key(&page, |c| c.0).map_or(off + (address - start) as usize, |c| changed[c].1 as usize + (address - page) as usize);
            into[..n].copy_from_slice(&self.copy.bytes[from..from + n]);
            address += n as u64; into = &mut into[n..];
        }
        true
    }
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let copy = Copy::new(open(args.get(1).map_or("shcopy2", String::as_str)));
    let t = std::time::Instant::now();
    eprintln!("{} regions, {} modules, changes in MB: {:?}", copy.regions.len(), copy.modules.len(), copy.looks.iter().map(|l| l.1.len() / 256).collect::<Vec<_>>());
    let base = copy.modules[0];
    let mut image = vec![0u8; copy.sizes[0] as usize];
    for &(a, len, off) in &copy.at { if a >= base && a + len <= base + copy.sizes[0] { let to = (a - base) as usize; image[to..to + len as usize].copy_from_slice(&copy.bytes[off..off + len as usize]); } }
    match args[0].as_str() {
        "names" => {
            let parts = copy.at.iter().map(|&(a, len, off)| Part { start: a, bytes: &copy.bytes[off..off + len as usize], program: copy.modules.iter().zip(&copy.sizes).any(|(m, s)| (*m..m + s).contains(&a)) }).collect();
            let held = Held::new(parts);
            let found = find(&held, None, Some(&[]), &|l| eprintln!("{:6.1}s {l}", t.elapsed().as_secs_f32()));
            for f in &found { eprintln!("{} good of {} types, {:?}", f.good, f.types.len(), f.layout); }
            let report = member_lists::report("held", found);
            print!("{}", member_lists::counts(&report));
            if let Some(out) = args.get(2) { std::fs::write(out, serde_json::to_string(&report).unwrap()).unwrap(); }
        }
        "world" => {
            let seen: Vec<Seen> = (0..copy.looks.len()).map(|look| Seen { copy: &copy, look }).collect();
            let moments: Vec<Moment> = seen.iter().map(|s| Moment::new(s)).collect();
            let mut classes = HashMap::new();
            if let Ok(pe) = PeImage::from_mapped(&image, base) { for c in enumerate_classes(&pe, 1) { for v in &c.vtables { classes.insert(base + u64::from(v.rva.0), c.name.clone()); } } }
            eprintln!("{} class tables with a name", classes.len());
            let about = About { build: "00".repeat(32), copied_by: "data".into(), moments: copy.looks.iter().map(|l| l.0 as f64 / 1000.0).collect(), base, label: vec![], sizes: Default::default() };
            let (map, _) = map_with_members(&Looks::Copies(&moments), about, &|table| classes.get(&table).cloned(), &|l| eprintln!("{:6.1}s {l}", t.elapsed().as_secs_f32())).unwrap();
            print!("{}", map.counts());
            if let Some(out) = args.get(2) { std::fs::write(out, serde_json::to_string(&map).unwrap()).unwrap(); }
        }
        other => panic!("{other}?"),
    }
    let _ = &copy.kinds;
}
