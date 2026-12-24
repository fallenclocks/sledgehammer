// saveflow <moment.json> <command> ... [--thread ID] [--file <copy of a free game>]
// saveflow <copy.bin> <exe> <gs hex> <command> ...   (copies of free games made by other lab tools)
use sledgehammer_emu::flow::{label, trace::{Run, Trace}};
use sledgehammer_emu::frozen::{Region, Source, World};
use std::io::Write;

#[path = "../registry.rs"]
mod registry;
#[path = "../names.rs"]
mod names;
#[path = "../members.rs"]
mod members;

pub struct Snap { map: memmap2::Mmap, regions: Vec<Region>, off: Vec<usize>, mods: Vec<u64>, gs: u64 }
impl Source for Snap {
    fn regions(&self) -> &[Region] { &self.regions }
    fn read(&self, a: u64, into: &mut [u8]) -> bool { let i = self.regions.partition_point(|r| r.start <= a); if i == 0 { return false } let r = &self.regions[i - 1]; let o = (a - r.start) as usize; if o + into.len() > r.len as usize { return false } into.copy_from_slice(&self.map[self.off[i - 1] + o..self.off[i - 1] + o + into.len()]); true }
    fn modules(&self) -> &[u64] { &self.mods }
    fn thread(&self) -> u64 { self.gs }
}
fn h(s: &str) -> u64 { u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap() }
pub fn open(path: &str, exe: &str, gs: u64) -> Snap {
    let map = unsafe { memmap2::Mmap::map(&std::fs::File::open(path).unwrap()).unwrap() };
    let mut v = vec![]; let mut mods = vec![];
    for l in std::fs::read_to_string(format!("{path}.txt")).unwrap().lines() {
        let p: Vec<&str> = l.splitn(6, ' ').collect(); if p[0] != "R" { continue }
        let fl: u8 = p[4].parse().unwrap(); let name = p.get(5).unwrap_or(&"").to_string(); let (s, n, o) = (h(p[1]), h(p[2]), h(p[3]) as usize);
        if n % 4096 != 0 { continue }
        if map[o..].starts_with(b"MZ") && (name.ends_with(".dll") || name.ends_with(".exe")) { if name.ends_with(exe) { mods.insert(0, s) } else { mods.push(s) } }
        v.push((Region { start: s, len: n, writable: fl & 1 != 0, executable: fl & 2 != 0, private: name.is_empty() }, o));
    }
    v.sort_by_key(|x| x.0.start);
    Snap { map, regions: v.iter().map(|x| x.0).collect(), off: v.iter().map(|x| x.1).collect(), mods, gs }
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// Writes the files, the busiest append streams, the sources and the decisions of one run.
fn dump(t: &Trace<'_>, w: &World<'_>, out: &str, saved: Option<(&[u8], &[sledgehammer_emu::flow::look::Piece])>) {
    let mut o = std::io::BufWriter::new(std::fs::File::create(out).unwrap());
    let ta = t.taint.as_ref().unwrap(); let mut used = std::collections::BTreeSet::new();
    let mut line = |o: &mut dyn Write, tag: &str, bytes: &[u8], labels: &[u64], steps: &[u64]| {
        writeln!(o, "{tag}").unwrap(); writeln!(o, "{}", hex(bytes)).unwrap();
        writeln!(o, "{}", labels.iter().map(|l| { used.insert(*l); format!("{l:x}") }).collect::<Vec<_>>().join(" ")).unwrap();
        writeln!(o, "{}", steps.iter().map(|l| l.to_string()).collect::<Vec<_>>().join(" ")).unwrap();
    };
    // pieces of the real save, by their place in it
    if let Some((b, pieces)) = saved { for p in pieces { let n = p.labels.len(); line(&mut o, &format!("STREAM {:x} {n} {n} 1 saved", p.from), &b[p.from..p.from + n], &p.labels, &[]) } }
    else {
    for f in &t.os.files { if f.write { line(&mut o, &format!("FILE {} {} {}", f.opened, f.stack.iter().map(|a| format!("{:x}", a - w.base)).collect::<Vec<_>>().join(","), f.path), &f.data, &f.labels, &[]) } }
    // rank the streams by how many different bytes of the game's writable memory they carry unmixed
    let mut rank: Vec<(usize, usize, u64)> = vec![];
    for (site, s) in &t.sites {
        let mut seen = std::collections::HashSet::new(); let mut n = 0;
        for r in &s.runs { n += r.bytes.len(); for l in &r.labels { if *l == label::MANY { continue } let v = ta.labels.list(*l); if v.len() <= 24 { for a in v { let a = a & !label::VIA; if w.region(a).is_some_and(|r| r.writable) && !w.is_library(a) { seen.insert(a); } } } } }
        rank.push((seen.len(), n, *site));
    }
    rank.sort_unstable(); rank.reverse();
    for (k, n, site) in rank.iter().take(12) {
        let s = &t.sites[site]; let runs: Vec<&Run> = s.runs.iter().collect();
        let b: Vec<u8> = runs.iter().flat_map(|r| r.bytes.iter().copied()).collect(); let l: Vec<u64> = runs.iter().flat_map(|r| r.labels.iter().copied()).collect(); let st: Vec<u64> = runs.iter().flat_map(|r| r.steps.iter().copied()).collect();
        line(&mut o, &format!("STREAM {site:x} {k} {n} {} {}", runs.len(), sledgehammer_emu::flow::trace::nearest(w, *site)), &b, &l, &st);
    }
    let mut rank: Vec<(usize, usize)> = t.buffers.done.iter().enumerate().map(|(i, r)| { let mut seen = std::collections::HashSet::new(); for l in &r.labels { if *l == label::MANY || *l == 0 { continue } let v = ta.labels.list(*l); if v.len() <= 24 { for a in v { let a = a & !label::VIA; if w.region(a).is_some_and(|r| r.writable) && !w.is_library(a) { seen.insert(a); } } } } (seen.len(), i) }).collect();
    rank.sort_unstable(); rank.reverse();
    for (k, i) in rank.iter().take(std::env::args().position(|a| a == "--top").map_or(24, |i| std::env::args().nth(i + 1).unwrap().parse().unwrap())) { let r = &t.buffers.done[*i]; line(&mut o, &format!("STREAM {:x} {k} {} 1 buffer", r.start, r.bytes.len()), &r.bytes, &r.labels, &r.steps); }
    }
    for l in &used { if *l & label::SET != 0 && *l != label::MANY { writeln!(o, "SET {l:x} {}", ta.labels.list(*l).iter().map(|a| format!("{a:x}")).collect::<Vec<_>>().join(" ")).unwrap() } }
    let mut a: Vec<_> = ta.access.iter().collect(); a.sort_by_key(|x| x.0);
    for (at, x) in a { writeln!(o, "A {at:x} {} {} {:x} {:x} {:x} {}", x.size, u8::from(x.float), x.base, x.pointer, x.rip, x.step).unwrap() }
    if !std::env::args().any(|a| a == "--no-branches") { for (step, rip, l) in &ta.branches { writeln!(o, "B {step} {rip:x} {}", ta.labels.list(*l).iter().map(|a| format!("{a:x}")).collect::<Vec<_>>().join(" ")).unwrap() } }
}

/// Sledgehammer's own `types` command on this copy, to hold it against `registry` here.
struct Same<'s>(&'s dyn Source, Vec<product::frozen::Region>);
impl product::frozen::Source for Same<'_> {
    fn regions(&self) -> &[product::frozen::Region] { &self.1 }
    fn read(&self, a: u64, into: &mut [u8]) -> bool { self.0.read(a, into) }
    fn modules(&self) -> &[u64] { self.0.modules() }
    fn thread(&self) -> u64 { self.0.thread() }
}
fn product(source: &dyn Source, out: Option<&str>, find: &[String]) {
    let t0 = std::time::Instant::now(); let regions = source.regions().iter().map(|r| product::frozen::Region { start: r.start, len: r.len as u64, writable: r.writable, executable: r.executable, private: r.private }).collect();
    let same = Same(source, regions); let world = product::frozen::World::new(&same).unwrap();
    match product::frozen::types::find(&world, &|line| println!("{:?} {line}", t0.elapsed())) {
        Err(e) => println!("{:?} {e}", t0.elapsed()),
        Ok(list) => { let r = sledgehammer_discover::frozen_types::report(world.base, "", "held", &list, &[]); println!("{:?}, {} MB read, layout {}", t0.elapsed(), world.bytes_held() >> 20, serde_json::to_string(&r.layout).unwrap()); print!("{}", sledgehammer_discover::frozen_types::summary(&r, find)); if let Some(o) = out { std::fs::write(o, serde_json::to_vec(&r).unwrap()).unwrap() } }
    }
}

#[cfg(windows)]
fn still(m: &sledgehammer_emu::moment::Moment, teb: u64) -> Box<dyn Source> {
    let pid = m.copy.strip_prefix("pid:").expect("a copy in a process").parse().unwrap();
    Box::new(sledgehammer_emu::process::Still::open(pid, m.modules.iter().map(|m| m.0).collect(), teb).unwrap())
}
#[cfg(not(windows))]
fn still(_: &sledgehammer_emu::moment::Moment, _: u64) -> Box<dyn Source> { panic!("a running copy is read on Windows; give --file here") }

#[cfg(windows)]
fn low() -> bool { sledgehammer_emu::process::free_memory() < 2 << 30 }
#[cfg(not(windows))]
fn low() -> bool { false }

fn main() {
    let mut a: Vec<String> = std::env::args().collect(); let args = a.clone();
    let get = |n: &str| args.iter().position(|x| x == n).map(|i| args[i + 1].clone());
    let has = |n: &str| args.iter().any(|x| x == n);
    let all = |n: &str| -> Vec<String> { args.iter().enumerate().filter(|(_, x)| *x == n).map(|(i, _)| args[i + 1].clone()).collect() };
    let moment = a[1].ends_with(".json").then(|| sledgehammer_emu::moment::Moment::load(&a[1]));
    let mut from = None;
    let source: Box<dyn Source> = if let Some(m) = &moment {
        let id = get("--thread").map_or(m.hit, |t| t.parse().unwrap()); let t = m.threads.iter().find(|t| t.id == id).expect("that thread"); from = Some(t.clone());
        let source: Box<dyn Source> = if let Some(f) = get("--file") { let exe = m.modules[0].1.clone(); Box::new(open(&f, &exe, t.teb)) } else { still(m, t.teb) };
        a.splice(2..2, [String::new(), String::new()]); source
    } else { Box::new(open(&a[1], &a[2], h(&a[3]))) };
    if a[4] == "product" { return product(&*source, get("--out").as_deref(), &all("--find")) }
    let t0 = std::time::Instant::now(); let w = World::new(&*source).unwrap();
    eprintln!("world {:?}, {} functions, {} library names", t0.elapsed(), w.functions.len(), w.names.len());
    match a[4].as_str() {
        "trace" => {
            let f = w.base + h(&a[5]); let args: Vec<u64> = a[6].split(',').map(|x| if let Some(p) = x.strip_prefix('*') { w.u64(h(p)).unwrap() } else { h(x) }).collect();
            let mut args4 = [0; 4]; args4[..args.len()].copy_from_slice(&args);
            let mut t = Trace::new(&w, !has("--plain")); t.by_buffer = has("--buffers"); t.streams = has("--streams") || t.by_buffer; t.until_open = has("--until-open"); t.os.follow_files = has("--cells");
            if let Some(g) = get("--given") { for g in g.split(',') { let (n, p) = g.split_once('=').unwrap(); t.os.given.push((n.into(), std::fs::read(p).unwrap())) } }
            if let Some(p) = get("--poke") { for l in std::fs::read_to_string(p).unwrap().lines() { let (at, v) = l.split_once(' ').unwrap(); let b: Vec<u8> = (0..v.len() / 2).map(|i| h(&v[i * 2..i * 2 + 2]) as u8).collect(); assert!(t.space.write(h(at), &b)); } }
            let mut c = t.start(f, args4); let t1 = std::time::Instant::now();
            let end = t.go(&mut c, get("--budget").map_or(2_000_000_000, |b| b.parse().unwrap()), None, |_, _| {});
            eprintln!("{end:?} {} after {} M instructions, {:?}", t.stopped, t.steps as f64 / 1e6, t1.elapsed());
            for (n, k) in &t.os.calls { eprintln!("  os {n} x{k}") }
            for (n, k) in &t.given_up { eprintln!("  given up x{k}: {n}") }
            for r in &t.os.removed { eprintln!("  {r}") }
            for f in &t.os.files { eprintln!("  file {} {} bytes write {}", f.path, f.data.len(), f.write) }
            if let Some(ta) = &t.taint { eprintln!("  label sets {} accesses {} decisions {}", ta.labels.sets.len(), ta.access.len(), ta.branches.len()) }
            // which cells of memory hold something that came out of a file, and what they held before and after
            if let Some(o) = get("--cells") {
                let ta = t.taint.take().unwrap(); let mut o = std::io::BufWriter::new(std::fs::File::create(o).unwrap());
                for (i, f) in t.os.files.iter().enumerate() { writeln!(o, "OPEN {i} {} {} {}", u8::from(f.write), f.data.len(), f.path).unwrap() }
                for (at, l) in ta.written(&t.space) { let v: Vec<String> = ta.labels.list(l).iter().filter(|a| (**a & !label::VIA) >> 40 == 0x30).map(|a| format!("{a:x}")).collect(); if !v.is_empty() { let mut b = [0]; t.space.read(at, &mut b); let mut c = [0]; let old = w.read(at, &mut c); writeln!(o, "C {at:x} {} {} {}", b[0], if old { c[0] as i32 } else { -1 }, v.join(" ")).unwrap() } }
                t.taint = Some(ta);
            }
            if let Some(o) = get("--mem") { let mut o = std::io::BufWriter::new(std::fs::File::create(o).unwrap()); for (at, b) in t.space.different() { writeln!(o, "{at:x} {b}").unwrap() } }
            if let Some(o) = get("--out") { if t.taint.is_some() { dump(&t, &w, &o, None) } else { for (i, f) in t.os.files.iter().filter(|f| f.write).enumerate() { std::fs::write(format!("{o}.{i}"), &f.data).unwrap() } } }
        }
        // goes on from where a live thread stood (G and X lines of the copy) until nothing more is written for a while
        "resume" => {
            let mut c = sledgehammer_emu::cpu::Cpu::default();
            if let Some(t) = &from { c.gpr = t.gpr; c.rip = t.rip; for i in 0..16 { c.xmm[i] = t.xmm[i] } c.set_flag_bits(t.flags & !0x100) } else {
                let regs = |tag: &str| -> Vec<String> { std::fs::read_to_string(format!("{}.txt", a[1])).unwrap().lines().find(|l| l.starts_with(tag)).unwrap().split(' ').skip(1).map(str::to_string).collect() };
                let g = regs("G "); for i in 0..16 { c.gpr[i] = h(&g[i]) } c.rip = h(&g[16]);
                for (i, x) in regs("X ").iter().enumerate() { c.xmm[i] = u128::from_str_radix(x, 16).unwrap() }
            }
            let mut t = Trace::new(&w, !has("--plain")); if has("--solo") { t.turn = u64::MAX } if let Some(t) = &mut t.taint { t.decisions = !has("--no-branches"); if let Some(n) = get("--most") { t.labels.most = n.parse().unwrap() } } t.buffers.steps = !has("--no-branches"); let stop_at = get("--stop-at").map(|x| w.base + h(&x)); let mut hit_stop = false; t.by_buffer = has("--buffers"); t.streams = has("--streams") || t.by_buffer; if let Some(n) = get("--away") { t.max_away = n.parse::<u64>().unwrap() * 1_000_000 } let t1 = std::time::Instant::now(); let mut quiet = 0; let mut last = (0, 0);
            if has("--team") { let m = moment.as_ref().expect("a moment file"); let team = sledgehammer_emu::flow::team::Team::new(m, &w); for e in &team.members { eprintln!("  thread {} {:?} in {}", e.id, e.wait, e.at) } t.team = Some(team); } let quiet_for: u64 = get("--quiet").map_or(4, |b| b.parse().unwrap());
            if let Some(g) = get("--given") { for g in g.split(',') { let (n, p) = g.split_once('=').unwrap(); t.os.given.push((n.into(), std::fs::read(p).unwrap())) } }
            let max: u64 = get("--max").map_or(3000, |m| m.parse().unwrap()); let count: Vec<u64> = get("--count").map_or(vec![], |c| c.split(',').map(|x| w.base + h(x)).collect()); let mut met: std::collections::BTreeMap<(u64, u64), u32> = Default::default(); let mut functions: sledgehammer_emu::frozen::FastSet<u64> = Default::default(); let mut said = std::time::Instant::now();
            // other values in chosen cells, to see that they and nothing else change the save
            if let Some(p) = get("--poke") { let mut n = 0; for l in std::fs::read_to_string(p).unwrap().lines() { let (at, v) = l.split_once(' ').unwrap(); let b: Vec<u8> = (0..v.len() / 2).map(|i| h(&v[i * 2..i * 2 + 2]) as u8).collect(); n += u32::from(t.space.write(h(at), &b)); } eprintln!("  {n} cells changed before the run") }
            let end = loop { let end = t.go(&mut c, 1_000_000, None, |to, c| { hit_stop |= stop_at == Some(to); functions.insert(to); if count.contains(&to) { *met.entry((to, w.u64(c.gpr[1]).unwrap_or(0))).or_default() += 1; } });
                if said.elapsed().as_secs() >= 20 { said = std::time::Instant::now(); eprintln!("  .. {} M instructions, {} functions, {} files, thread {}, {:?}", t.steps / 1_000_000, functions.len(), t.os.files.len(), t.team.as_ref().map_or(0, |x| x.members[x.now].id), t1.elapsed()) } let now = (t.os.files.len(), t.os.files.iter().map(|f| f.written).sum::<usize>()); quiet = if now == last { quiet + 1 } else { 0 }; last = now; if end != sledgehammer_emu::frozen::End::Budget || hit_stop || low() || quiet >= quiet_for || t.steps > max * 1_000_000 { break end } };
            eprintln!("{end:?} {} after {} M instructions, {:?}", t.stopped, t.steps as f64 / 1e6, t1.elapsed());
            t.finish(); if low() { eprintln!("  stopped: this PC runs out of memory") }
            for r in &t.os.removed { eprintln!("  {r}") }
            { let b = sledgehammer_emu::flow::trace::backtrace(&w, &mut t.space, &c); eprintln!("  stack: {}", b.iter().take(16).map(|a| format!("{:x}", a - w.base)).collect::<Vec<_>>().join(" < ")) }
            for f in &t.os.files { eprintln!("  file {} {} bytes write {}", f.path, f.data.len(), f.write) }
            for (n, k) in &t.given_up { eprintln!("  given up x{k}: {n}") }
            eprintln!("  {} different functions ran", functions.len());
            for ((f, class), n) in &met { eprintln!("  entered {:x} with {:x} x{n}", f - w.base, class.wrapping_sub(w.base)) }
            if let Some(team) = &t.team { eprintln!("  {} turns", team.turns); for e in &team.members { eprintln!("  thread {} ran {} now {:?}", e.id, e.ran, e.wait) } }
            if let Some(t) = &t.taint { eprintln!("  {} AVX instructions followed", t.avx) }
            // the real save, unpacked: which of its bytes stand in what the copy wrote, and where they came from
            if let Some(p) = get("--look") {
                let save = std::fs::read(p).unwrap(); let t2 = std::time::Instant::now(); let found = sledgehammer_emu::flow::look::look(&t, &save);
                let n: usize = found.iter().map(|p| p.labels.len()).sum(); let k = found.iter().flat_map(|p| &p.labels).filter(|l| **l != 0 && **l != label::MANY).count(); let many = found.iter().flat_map(|p| &p.labels).filter(|l| **l == label::MANY).count();
                eprintln!("  of the {} bytes of the real save {n} stand in what the copy wrote ({:.1}%), {k} of them with a known place, {many} from too many places; {} pieces, {:?}", save.len(), 100.0 * n as f64 / save.len() as f64, found.len(), t2.elapsed());
                if let (Some(o), true) = (get("--saved"), t.taint.is_some()) { dump(&t, &w, &o, Some((&save, &found))) }
            }
            if let (Some(o), true) = (get("--out"), t.taint.is_some()) { dump(&t, &w, &o, None) }
        }
        "blind" => blind(&w, get("--out").as_deref().unwrap_or("/dev/stdout"), get("--budget").map_or(400_000, |b| b.parse().unwrap()), get("--skip").map_or(String::new(), |x| x)),
        "types" => types(&w, &get("--new").expect("--new out.json of classes-without-rtti"), &get("--base").expect("--base base.json")),
        "registry" => {
            let save = get("--look").map_or(vec![], |p| std::fs::read(p).unwrap()); let mut r = registry::Registry::read(&w, &all("--tables"), &save); r.save(&get("--out").expect("--out registry.json, a private file"));
            let members = members::members(&w, &mut r); if let Some(o) = get("--members") { std::fs::write(o, members.iter().map(|m| format!("{}\t{}\t{:x?}\t{:x}\t{}\t{}\t{}\n", r.kind_name(m.ty), m.name, m.way, m.at, m.len, u8::from(m.same), m.objects)).collect::<String>()).unwrap() }
            if let Some(saved) = get("--saved") { names::names(&w, &r, &saved, &save, get("--nodes").as_deref(), get("--tags").as_deref(), get("--texts").as_deref(), &members, &get("--named").expect("--named names.txt, a private file")) }
        },
        c => panic!("{c}?"),
    }
    let _ = std::io::stdout().flush();
}

/// Calls every function of the game with the objects its callers hand to it, and lists those that open a file to write.
/// Then runs each of those once more with provenance and counts how many different cells of the game it writes out.
fn blind(w: &World<'_>, out: &str, budget: u64, skip: String) {
    use sledgehammer_emu::frozen::{End, FastMap, FastSet};
    use std::sync::{atomic::{AtomicU64, AtomicUsize, Ordering}, Mutex};
    let t0 = std::time::Instant::now();
    let wanted: FastSet<u64> = w.functions.iter().map(|f| f.start).collect();
    let mut known: FastMap<u64, Vec<u64>> = FastMap::default();
    for _ in 0..3 { let more = w.first_arguments(&wanted, &known); let mut n = 0; for (f, v) in more { let k = known.entry(f).or_default(); for a in v { if k.len() < 12 && !k.contains(&a) { k.push(a); n += 1 } } } if n == 0 { break } }
    eprintln!("{:?}: arguments known for {} of {} functions", t0.elapsed(), known.len(), w.functions.len());
    let calls = AtomicU64::new(0); let steps = AtomicU64::new(0); let hits = Mutex::new(vec![]); let returned = AtomicUsize::new(0);
    let seen: Mutex<FastMap<u64, Vec<[u64; 4]>>> = Mutex::new(FastMap::default());
    // round 1: arguments that the callers' code spells out. Round 2 and 3: arguments that were seen on the way.
    let mut jobs: Vec<(u64, Vec<[u64; 4]>, bool)> = w.functions.iter().map(|f| match known.get(&f.start) { Some(k) => (f.start, k.iter().map(|a| [*a, 0, 0, 0]).collect(), true), None => (f.start, vec![[0; 4]], false) }).collect();
    let mut tried: FastSet<(u64, [u64; 4])> = FastSet::default();
    for round in 0..3 {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| { for _ in 0..2 { s.spawn(|| {
            let mut t = Trace::new(w, false); t.until_open = true; t.max_away = 100_000; let mut mine: FastMap<u64, Vec<[u64; 4]>> = FastMap::default();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed); let Some((f, args, own)) = jobs.get(i) else { break };
                let mut ok = false; let mut slow = 0;
                for a in args {
                    t.clear(); let mut c = t.start(*f, *a);
                    let end = t.go(&mut c, budget, None, |to, c| { let k = mine.entry(to).or_default(); if k.len() < 4 { let v = [c.gpr[1], c.gpr[2], c.gpr[8], c.gpr[9]]; let scratch = |x: u64| x >> 40 == w.scratch_at() >> 40; if !v.iter().any(|x| scratch(*x)) && !k.iter().any(|q| q[0] == v[0]) { k.push(v) } } });
                    calls.fetch_add(1, Ordering::Relaxed); steps.fetch_add(t.steps, Ordering::Relaxed); ok |= end == End::Returned;
                    if let Some(x) = t.os.files.iter().find(|x| x.write) { hits.lock().unwrap().push((*f, *a, *own, x.path.clone(), t.steps)); break }
                    if end == End::Budget { slow += 1; if slow > 2 { break } }
                }
                if ok && round == 0 { returned.fetch_add(1, Ordering::Relaxed); }
            }
            let mut all = seen.lock().unwrap(); for (f, v) in mine { let k = all.entry(f).or_default(); for a in v { if k.len() < 6 && !k.iter().any(|q| q[0] == a[0]) { k.push(a) } } }
        }); } });
        for (f, a, _) in &jobs { for a in a { tried.insert((*f, *a)); } }
        let done: FastSet<u64> = hits.lock().unwrap().iter().map(|h| h.0).collect();
        jobs = seen.lock().unwrap().iter().filter(|(f, _)| !done.contains(f)).map(|(f, v)| (*f, v.iter().filter(|a| !tried.contains(&(*f, **a))).copied().collect::<Vec<_>>(), false)).filter(|j| !j.1.is_empty()).collect();
        eprintln!("{:?}: round {round}: {} calls, {} M instructions, {} open a file to write; {} functions with new arguments", t0.elapsed(), calls.load(Ordering::Relaxed), steps.load(Ordering::Relaxed) / 1_000_000, hits.lock().unwrap().len(), jobs.len());
    }
    let mut hits = hits.into_inner().unwrap(); hits.sort();
    eprintln!("{:?}: {} calls, {} M instructions, {} functions returned at least once, {} open a file to write", t0.elapsed(), calls.load(Ordering::Relaxed), steps.load(Ordering::Relaxed) / 1_000_000, returned.load(Ordering::Relaxed), hits.len());
    let mut o = std::io::BufWriter::new(std::fs::File::create(out).unwrap()); let mut rows = vec![];
    for (f, a, own, path, _) in &hits {
        if !skip.is_empty() && path.contains(&skip) { continue }
        let mut t = Trace::new(w, true); let mut c = t.start(*f, *a); let end = t.go(&mut c, 60_000_000, None, |_, _| {});
        let ta = t.taint.as_ref().unwrap(); let mut cells = std::collections::HashSet::new(); let mut objects = std::collections::HashSet::new(); let mut bytes = 0; let mut files = vec![];
        for x in t.os.files.iter().filter(|x| x.write) { bytes += x.data.len(); files.push(x.path.rsplit(['/', '\\']).next().unwrap_or("").to_string());
            for l in &x.labels { if *l == label::MANY { continue } for e in ta.labels.list(*l) { let e = e & !label::VIA; if w.region(e).is_some_and(|r| r.writable) && !w.is_library(e) { cells.insert(e & !3); if let Some(k) = ta.access.get(&e) { objects.insert(k.pointer); } } } } }
        rows.push((cells.len(), objects.len(), bytes, *f - w.base, a[0], *own, end, t.steps, files.join(","))); files.clear();
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    for r in &rows { writeln!(o, "{:x} arg {:x} {} cells {} objects {} bytes {} {:?} steps {} files {}", r.3, r.4, if r.5 { "given" } else { "tried" }, r.0, r.1, r.2, r.6, r.7, r.8).unwrap() }
    eprintln!("{:?}: done", t0.elapsed());
}

/// Scores recovered classes against a type list that the game itself keeps: engines often give every object a first virtual
/// function that returns its type. Each table's first function is called with an empty object, and what comes back is kept
/// when it is a record that points at another such record at a fixed place: its parent.
fn types(w: &World<'_>, new: &str, base: &str) {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    let load = |p: &str| -> serde_json::Value { serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap() }; let (n, b) = (load(new), load(base));
    let pairs = |v: &serde_json::Value| -> Vec<(u64, u64)> { v.as_array().unwrap().iter().map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap())).collect() };
    let old: Vec<(u64, u64)> = b["vtables"].as_array().unwrap().iter().flat_map(|v| { let c = v["rva"].as_u64().unwrap(); v["base_vtable_hints"].as_array().unwrap().iter().map(move |p| (c, p.as_u64().unwrap())).collect::<Vec<_>>() }).collect();
    let mut tables: BTreeSet<u64> = n["tables"].as_object().unwrap().keys().map(|k| k.parse().unwrap()).collect(); tables.extend(b["vtables"].as_array().unwrap().iter().map(|v| v["rva"].as_u64().unwrap()));
    let mut t = Trace::new(w, false); let mut of: BTreeMap<u64, u64> = BTreeMap::new(); let blank = w.scratch_at();
    for &table in &tables {
        let Some(f) = w.u64(w.base + table).filter(|f| w.is_function(*f)) else { continue };
        t.clear(); t.space.write(blank, &(w.base + table).to_le_bytes()); let mut c = t.start(f, [blank, 0, 0, 0]);
        if t.go(&mut c, 20_000, None, |_, _| {}) != sledgehammer_emu::frozen::End::Returned { continue }
        let r = c.gpr[0]; if r % 8 != 0 || !w.region(r).is_some_and(|x| x.writable) || w.is_library(r) { continue }
        of.insert(table, r);
    }
    let records: BTreeSet<u64> = of.values().copied().collect();
    let votes: Vec<(usize, usize, u64)> = (0..32u64).map(|i| (records.iter().filter(|r| w.u64(**r + i * 8).is_some_and(|p| p != **r && records.contains(&p))).count(), records.iter().filter(|r| w.u64(**r + i * 8) == Some(0)).count(), i * 8)).collect();
    let best = votes.iter().max().unwrap(); println!("{} tables, {} give a record, {} different records; parent at +{:x} ({} records, {} empty there); next best {:?}", tables.len(), of.len(), records.len(), best.2, best.0, best.1, { let mut v = votes.clone(); v.sort(); v.reverse(); v[1] });
    let at = best.2; let up = |r: u64| w.u64(r + at).filter(|p| *p != 0);
    let line = |r: u64| { let mut v = vec![r]; while let Some(p) = up(*v.last().unwrap()) { if v.contains(&p) || v.len() > 60 { break } v.push(p) } v };
    // a record is a type when its line ends where most lines end
    let mut roots: HashMap<u64, usize> = HashMap::new(); for r in &records { *roots.entry(*line(*r).last().unwrap()).or_default() += 1 } let mut top: Vec<_> = roots.iter().map(|(a, b)| (*b, *a)).collect(); top.sort(); top.reverse(); println!("lines end at {:?}", top.iter().take(5).map(|x| x.0).collect::<Vec<_>>());
    let good: BTreeSet<u64> = top.iter().filter(|x| x.0 >= 5).map(|x| x.1).collect(); let ty = |t: u64| of.get(&t).copied().filter(|r| good.contains(line(*r).last().unwrap()));
    println!("{} tables belong to {} types", tables.iter().filter(|t| ty(**t).is_some()).count(), tables.iter().filter_map(|t| ty(*t)).collect::<BTreeSet<_>>().len());
    for (name, list) in [("new", pairs(&n["pairs"])), ("new, by write order only", pairs(&n["byorder"])), ("today", old)] {
        let mut c = [0usize; 7]; let mut hasparent: BTreeSet<u64> = BTreeSet::new();
        for (a, p) in &list {
            let (Some(x), Some(y)) = (ty(*a), ty(*p)) else { c[6] += 1; continue }; let l = line(x);
            let k = if x == y { 0 } else if l.get(1) == Some(&y) { 1 } else if l.contains(&y) { 2 } else if line(y).contains(&x) { 3 } else { 4 }; c[k] += 1; if k < 3 { hasparent.insert(x); }
        }
        println!("{name}: {} pairs: same type {}, direct parent {}, further ancestor {}, reversed {}, wrong {}; {} not in the game's list; {} types with a right pair", list.len(), c[0], c[1], c[2], c[3], c[4], c[6], hasparent.len());
    }
}
