//! Names for the places that a save came from: "type.field". Every object that the game's own type list describes is laid out,
//! with the structures and lists inside it, and each traced byte of the save is looked up in that map. A save that writes the
//! name of a field before its value gives a second source of names (`--tags`, made by py/tagged.py).
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;

use sledgehammer_emu::flow::label;
use sledgehammer_emu::frozen::World;

use crate::members::Member;
use crate::registry::{step8, vote, Registry};

const DEEP: u32 = 8;
const LONGEST_LIST: u64 = 200_000;
const TOP: u32 = u32::MAX;

/// A stretch of memory with one meaning: `step` says how it belongs to `up`, another stretch or an object.
struct Part { start: u64, len: u32, up: u32, step: Step, leaf: bool }
#[derive(Clone, Copy)]
enum Step { Object(u64), Field(u64, u16), Element(u32), /** A member that a function of this name reads. */ Member(u32) }

/// Where the elements of a list stand.
enum Held { No, Inside(u64), Elsewhere }
fn held(name: &str) -> Held {
    if name.starts_with("array:") { return Held::Elsewhere }
    let n = name.strip_prefix("static:").and_then(|x| x.split_once(',')).or_else(|| name.strip_prefix('[').and_then(|x| x.split_once(']')));
    n.and_then(|n| n.0.parse().ok()).map_or(Held::No, Held::Inside)
}

struct Map<'a, 'w> { w: &'a World<'w>, r: &'a Registry, parts: Vec<Part>, /** Addresses to name, sorted; parts without any of them are dropped. None keeps all. */ cells: Option<&'a [u64]>, /** Pointer to the values kept apart. */ holder: Option<u64>, members: &'a [Member], lists: usize, seen: usize }

impl<'a, 'w> Map<'a, 'w> {
    fn new(w: &'a World<'w>, r: &'a Registry, cells: Option<&'a [u64]>, holder: Option<u64>, members: &'a [Member]) -> Self { Self { w, r, parts: vec![], cells, holder, members, lists: 0, seen: 0 } }
    fn size(&self, kind: u64) -> Option<u32> { self.r.size(kind) }
    fn wanted(&self, start: u64, len: u32) -> bool { self.cells.is_none_or(|c| c.get(c.partition_point(|a| *a < start)).is_some_and(|a| *a < start + u64::from(len))) }
    /// Adds a part and what is inside it; without a wanted cell all of it is taken back.
    fn part(&mut self, start: u64, len: u32, up: u32, step: Step, inside: impl FnOnce(&mut Self, u32) -> bool) -> bool {
        let i = self.parts.len(); self.parts.push(Part { start, len, up, step, leaf: false }); self.seen += 1;
        let below = inside(self, i as u32); let own = (self.cells.is_some() || !below) && self.wanted(start, len); if below || own { self.parts[i].leaf = own; } else { self.parts.truncate(i) } below || own
    }
    /// Lays out one value of `kind` at `at`; `room` is the most it can take.
    fn value(&mut self, at: u64, kind: u64, room: u32, up: u32, step: Step, deep: u32) -> bool {
        let len = self.size(kind).unwrap_or(room.min(8)).min(room);
        self.part(at, len, up, step, |m, i| {
            if deep >= DEEP { return false }
            if m.r.types.contains_key(&kind) { return m.fields(at, 0, kind, i, deep + 1) }
            let r = m.r; let Some(k) = r.kinds.get(&kind) else { return false }; let Some(inner) = k.inner else { return false };
            let (a, count) = match held(&k.name) {
                Held::No => return false, Held::Inside(n) => (at, n),
                Held::Elsewhere => { let (Some(a), Some(n)) = (m.w.u64(at), m.w.u64(at + 8)) else { return false }; let (cap, count) = (n & 0xFFFF_FFFF, n >> 32); if a < 0x10000 || count > cap || count > LONGEST_LIST || !m.w.region(a).is_some_and(|r| r.writable) { return false } (a, count) }
            };
            let Some(size) = m.size(inner) else { return false }; m.lists += 1; let mut any = false;
            for k in 0..count { let p = a + k * u64::from(size); if m.w.region(p).is_none() { break } any |= m.value(p, inner, size, i, Step::Element(k as u32), deep + 1) } any
        })
    }
    fn fields(&mut self, at: u64, apart: u64, ty: u64, up: u32, deep: u32) -> bool {
        let r = self.r; let mut any = false;
        for t in r.line(ty) {
            let ty = &r.types[&t]; let mut places: Vec<(bool, u32)> = ty.fields.iter().map(|f| (f.apart, f.place)).collect(); places.sort_unstable();
            for (k, f) in ty.fields.iter().enumerate() {
                let base = if f.apart { apart } else { at }; if base == 0 { continue }
                let next = places.iter().find(|p| p.0 == f.apart && p.1 > f.place).map_or(if f.apart { f.place + 64 } else { ty.size.max(f.place + 1) }, |p| p.1);
                any |= self.value(base + u64::from(f.place), f.kind, next - f.place, up, Step::Field(t, k as u16), deep);
            }
        }
        any
    }
    fn object(&mut self, at: u64, ty: u64, of: &HashMap<u64, Vec<u32>>) { let r = self.r; let w = self.w; let a = self.holder.filter(|_| has_apart(r, ty)).and_then(|h| self.w.u64(at + h)).unwrap_or(0); self.part(at, r.types.get(&ty).map_or(0, |t| t.size), TOP, Step::Object(ty), |m, i| { let mut any = m.fields(at, a, ty, i, 0);
        for k in of.get(&ty).into_iter().flatten() { let x = &m.members[*k as usize]; if let Some(p) = x.way.iter().try_fold(at, |p, s| w.u64(p + s).filter(|p| *p > 0x10000)) { any |= m.part(p + x.at, x.len, i, Step::Member(*k), |_, _| false) } } any }); }
    /// The path below the object, and the object's type.
    fn name(&self, mut i: u32) -> (u64, String) {
        let mut steps = vec![]; loop { let p = &self.parts[i as usize]; steps.push(p.step); if p.up == TOP { break } i = p.up }
        let mut s = String::new(); let mut ty = 0;
        for x in steps.iter().rev() { match x { Step::Object(t) => ty = *t, Step::Field(t, k) => { if !s.is_empty() { s.push('.') } s += &self.r.types[t].fields[*k as usize].name } Step::Element(k) => s += &format!("[{k}]"), Step::Member(k) => { let m = &self.members[*k as usize]; if !m.same { s += "~" } s += &m.name; s += "()" } } }
        (ty, s)
    }
}
fn has_apart(r: &Registry, ty: u64) -> bool { r.line(ty).iter().any(|t| r.types[t].fields.iter().any(|f| f.apart)) }

/// The pointer to values kept apart: set in the objects that have such fields, and not in others.
fn holder(w: &World<'_>, r: &Registry) -> Option<u64> {
    let mut memo: HashMap<u64, bool> = HashMap::new(); let (with, without): (Vec<_>, Vec<_>) = r.objects.iter().partition(|o| *memo.entry(o.1).or_insert_with(|| has_apart(r, o.1)));
    let some = |v: &[(u64, u64)]| -> Vec<u64> { v.iter().step_by((v.len() / 4000).max(1)).map(|o| o.0).collect() }; let (a, b) = (some(&with), some(&without));
    let set = |v: &[u64], p: u64| v.iter().filter(|o| w.u64(**o + p).is_some_and(|x| x > 0x10000 && x % 8 == 0 && !r.types.contains_key(&x) && w.region(x).is_some_and(|g| g.writable))).count() * 1000 / v.len().max(1);
    let best = (1..32u64).map(|i| i * 8).map(|p| (set(&a, p) as i64 - set(&b, p) as i64, std::cmp::Reverse(p))).max().filter(|v| !a.is_empty() && v.0 > 0).map(|v| v.1.0);
    println!("{} objects have values kept apart; the pointer to them: {:x?}, set in {} of 1000 of them and in {} of 1000 others", with.len(), best, best.map_or(0, |p| set(&a, p)), best.map_or(0, |p| set(&b, p))); best
}

/// A value that the save itself names.
struct Tag { offset: usize, len: usize, record: usize, id: u64, class: String, path: String }
fn tags(path: &str) -> Vec<Tag> {
    std::fs::read_to_string(path).unwrap().lines().filter_map(|l| { let p: Vec<&str> = l.split('\t').collect(); (p.len() >= 7).then(|| Tag { offset: p[0].parse().unwrap(), len: p[1].parse().unwrap(), record: p[2].parse().unwrap(), id: u64::from_str_radix(p[3], 16).unwrap(), class: p[4].into(), path: p[5].into() }) }).collect()
}

const FNV: u64 = 0xCBF2_9CE4_8422_2325;
fn fnv(from: u64, of: &[u64]) -> u64 { of.iter().flat_map(|v| v.to_le_bytes()).fold(from, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)) }
/// One step of MurmurHash64A over `b`, going on from `a`.
fn murmur(a: u64, b: u64) -> u64 { const M: u64 = 0xC6A4_A793_5BD1_E995; let k = b.wrapping_mul(M); (a ^ (k ^ k >> 47).wrapping_mul(M)).wrapping_mul(M) }

/// Records of the save that name their class and their object: is there a live object of that class with that number in it, and
/// do its fields hold the same values? The same is asked of another object of the class, since most values are the usual ones.
fn live(w: &World<'_>, r: &Registry, tags: &[Tag], save: &[u8], holder: Option<u64>, out: &mut dyn Write) {
    let mut records: BTreeMap<usize, Vec<&Tag>> = BTreeMap::new(); for t in tags { records.entry(t.record).or_default().push(t); }
    let classes: HashSet<&str> = tags.iter().map(|t| t.class.as_str()).collect(); let ids: HashSet<u64> = tags.iter().map(|t| t.id).filter(|i| *i > 0xFFFF).collect();
    let mut of: HashMap<&str, Vec<u64>> = HashMap::new(); for (at, ty) in &r.objects { let n = r.kind_name(*ty); if classes.contains(n) { of.entry(n).or_default().push(*at); } }
    let mut ty_of: HashMap<u64, u64> = r.objects.iter().copied().collect();
    // objects of scripted classes hold a pointer to their type: that finds those whose class table is not on the list
    let (n, own) = vote(step8(0x80).skip(1), |p| r.objects.iter().step_by((r.objects.len() / 200_000).max(1)).filter(|o| w.u64(o.0 + p) == Some(o.1)).count());
    if n > 0 { let wanted: HashMap<u64, &str> = r.types.iter().filter(|t| classes.contains(t.1.name.as_str())).map(|t| (*t.0, t.1.name.as_str())).collect(); let mut b = vec![0u8; 1 << 20]; let mut more = 0;
        for g in w.source().regions().iter().filter(|g| g.writable) { let mut at = g.start; while at < g.start + g.len { let k = (g.start + g.len - at).min(1 << 20) as usize;
            if w.source().read(at, &mut b[..k]) { for (i, x) in b[..k].chunks_exact(8).enumerate() { let x = u64::from_le_bytes(x.try_into().unwrap()); let Some(n) = wanted.get(&x) else { continue }; let o = (at + i as u64 * 8).wrapping_sub(own); if ty_of.contains_key(&o) || !w.u64(o).and_then(|t| w.u64(t)).is_some_and(|f| w.in_code(f)) { continue } ty_of.insert(o, x); of.entry(n).or_default().push(o); more += 1; } }
            at += k as u64; } }
        println!("objects hold their type at +{own:x}; {more} more objects found by it"); }
    let mut by_id: HashMap<(&str, u64), Vec<u64>> = HashMap::new(); let mut stands: BTreeMap<u64, usize> = BTreeMap::new();
    for (n, v) in &of { for at in v { let size = r.types.get(&ty_of[at]).map_or(0, |t| t.size).min(0x400); let mut b = vec![0; size as usize]; if !w.source().read(*at, &mut b) { continue }
        for (i, x) in b.chunks_exact(8).enumerate() { let x = u64::from_le_bytes(x.try_into().unwrap()); if ids.contains(&x) { let e = by_id.entry((n, x)).or_default(); if !e.contains(at) { e.push(*at) } *stands.entry(i as u64 * 8).or_default() += 1; } } } }
    println!("records of the save with named fields: {}, of {} classes; {} of the classes have live objects ({}); places where a record's number stands in one: {:x?}", records.len(), classes.len(), of.len(), of.values().map(Vec::len).sum::<usize>(), stands.iter().map(|(a, n)| (*n, *a)).rev().take(6).collect::<Vec<_>>());
    // the number may be worked out from two members of the object: whose part it is, and the name of the part
    let class_ids: HashMap<&str, HashSet<u64>> = tags.iter().filter(|t| t.id > 0xFFFF).fold(HashMap::new(), |mut m, t| { m.entry(t.class.as_str()).or_insert_with(HashSet::new).insert(t.id); m });
    type Rule = (&'static str, fn(u64, u64) -> u64); let rules: [Rule; 5] = [("a", |a, _| a), ("a ^ b", |a, b| a ^ b), ("one step of MurmurHash64A over b, from a", murmur), ("FNV-1a of a, then b", |a, b| fnv(FNV, &[a, b])), ("FNV-1a of b, from a", |a, b| fnv(a, &[b]))];
    let mut hits: HashMap<(usize, usize, usize), Vec<(u64, u64)>> = HashMap::new();
    for (n, v) in &of { let Some(ids) = class_ids.get(n) else { continue }; for at in v { let mut b = [0; 0x80]; if !w.source().read(*at, &mut b) { continue } let q: Vec<u64> = b.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        for (k, r) in rules.iter().enumerate() { for i in 1..16 { if q[i] == 0 { continue } for j in 1..16 { if (k == 0) != (j == 1) && k == 0 || k > 0 && i == j { continue } let x = r.1(q[i], q[j]); if ids.contains(&x) { hits.entry((k, i, j)).or_default().push((x, *at)); } } } } } }
    let mut best: Vec<_> = hits.iter().map(|(r, v)| (v.len(), *r)).collect(); best.sort_unstable(); best.reverse();
    println!("how a record's number is worked out from two members of its live object (objects, rule, places): {:?}", best.iter().take(4).map(|(n, (k, i, j))| (*n, rules[*k].0, format!("a +{:x}, b +{:x}", i * 8, j * 8))).collect::<Vec<_>>());
    // without a part name the number of the owner itself counts
    if let Some((_, (k, i, j))) = best.first() { let mut more = hits[&(*k, *i, *j)].clone(); if *k > 0 { if let Some(v) = hits.get(&(0, *i, 1)) { more.extend(v.iter().filter(|(_, at)| w.u64(at + *j as u64 * 8) == Some(0))) } }
        by_id.clear(); for (x, at) in more { let n = of.iter().find(|(_, v)| v.contains(&at)).map(|n| *n.0).unwrap(); let e = by_id.entry((n, x)).or_default(); if !e.contains(&at) { e.push(at) } } }
    let layout = |at: u64| -> HashMap<String, (u64, u32)> { let mut m = Map::new(w, r, None, holder, &[]); m.object(at, ty_of[&at], &HashMap::new()); (0..m.parts.len()).filter(|i| m.parts[*i].leaf).map(|i| (m.name(i as u32).1, (m.parts[i].start, m.parts[i].len))).collect() };
    let mut c = [0usize; 4]; let mut full = 0; let mut n = [[0usize; 3]; 2]; // [its own object, another]: [same, different, no such field or another length]
    for t in records.values() {
        let class = t[0].class.as_str(); let Some(v) = of.get(class) else { c[0] += 1; continue }; let Some(own) = by_id.get(&(class, t[0].id)) else { c[1] += 1; continue }; if own.len() > 1 { c[3] += 1 } else { c[2] += 1 }
        let other = v.iter().find(|a| !own.contains(a));
        for (k, at) in [Some(&own[0]), other].into_iter().enumerate() { let Some(at) = at else { continue }; let l = layout(*at);
            for x in t { let mut b = vec![0; x.len]; match l.get(&x.path) { Some((a, len)) if *len as usize == x.len && w.source().read(*a, &mut b) => { let same = b == save[x.offset..x.offset + x.len]; n[k][usize::from(!same)] += 1; if k == 0 { full += usize::from(same && b.iter().any(|x| *x != 0)); writeln!(out, "L\t{}\t{}\t{a:x}\t{}\t{class}.{}", x.offset, x.len, u8::from(same), x.path).unwrap() } } _ => n[k][2] += 1 } } }
    }
    println!("records without a live object of the class {}, with one but none with its number {}, with exactly one {}, with several {}", c[0], c[1], c[2], c[3]);
    println!("fields of those with the number: {} hold the same value ({full} of them not zero), {} another, {} not comparable; in another object of the class: {} the same, {} another, {} not comparable", n[0][0], n[0][1], n[0][2], n[1][0], n[1][1], n[1][2]);
}

#[derive(Clone, Copy, PartialEq)]
enum Is { Nothing, Place, Object(u64), Name(u32), ListName }

pub fn names(w: &World<'_>, r: &Registry, saved: &str, save: &[u8], nodes: Option<&str>, own: Option<&str>, texts: Option<&str>, members: &[Member], out: &str) {
    let t0 = std::time::Instant::now(); let holder = holder(w, r); let mut f = std::io::BufWriter::new(std::fs::File::create(out).unwrap());
    // the traced save: a label per byte, and the places behind each label
    let text = std::fs::read_to_string(saved).unwrap(); let mut lines = text.lines(); let mut labels: Vec<u64> = vec![0; save.len()]; let mut sets: HashMap<u64, Vec<u64>> = HashMap::new(); let hx = |s: &str| u64::from_str_radix(s, 16).unwrap();
    while let Some(l) = lines.next() {
        if l.starts_with("STREAM ") { let from = hx(l.split(' ').nth(1).unwrap()) as usize; lines.next(); for (i, x) in lines.next().unwrap().split_whitespace().enumerate() { labels[from + i] = hx(x) } lines.next(); }
        else if l.starts_with("SET ") { let mut p = l.split_whitespace().skip(1); let n = hx(p.next().unwrap()); sets.insert(n, p.map(hx).collect()); }
    }
    let from = |l: u64| -> Vec<u64> { let v = if l == 0 || l == label::MANY { vec![] } else if l & label::SET != 0 { sets.get(&l).cloned().unwrap_or_default() } else { vec![l] }; v.into_iter().filter(|a| a & label::VIA == 0).collect() };
    let used: HashSet<u64> = labels.iter().copied().collect(); let mut cells: Vec<u64> = used.iter().flat_map(|l| from(*l)).collect(); cells.sort_unstable(); cells.dedup();
    let mut m = Map::new(w, r, Some(&cells), holder, members); let mut of: HashMap<u64, Vec<u32>> = HashMap::new(); for t in r.types.keys() { let line = r.line(*t); let v: Vec<u32> = members.iter().enumerate().filter(|m| line.contains(&m.1.ty)).map(|m| m.0 as u32).collect(); if !v.is_empty() { of.insert(*t, v); } }
    for (at, ty) in &r.objects { m.object(*at, *ty, &of) }
    let mut leaves: Vec<u32> = (0..m.parts.len() as u32).filter(|i| m.parts[*i as usize].leaf && m.parts[*i as usize].up != TOP).collect(); leaves.sort_unstable_by_key(|i| (m.parts[*i as usize].start, m.parts[*i as usize].len)); let starts: Vec<u64> = leaves.iter().map(|i| m.parts[*i as usize].start).collect();
    let mut whole: Vec<(u64, u64, u64)> = r.objects.iter().filter_map(|(a, ty)| r.types.get(ty).filter(|t| t.size > 0).map(|t| (*a, a + u64::from(t.size), *ty))).collect(); whole.sort_unstable();
    println!("{} objects laid out, {} values, {} lists followed; {} places to name; {:?}", r.objects.len(), m.seen, m.lists, cells.len(), t0.elapsed());
    let find = |a: u64| -> Option<u32> { let k = starts.partition_point(|s| *s <= a); (k.saturating_sub(24)..k).rev().map(|k| leaves[k]).filter(|i| { let p = &m.parts[*i as usize]; a < p.start + u64::from(p.len) }).min_by_key(|i| { let p = &m.parts[*i as usize]; (p.len, match p.step { Step::Member(k) => if members[k as usize].same { 1 } else { 2 }, _ => 0 }) }) };
    let object = |a: u64| -> Option<(u64, u64)> { let k = whole.partition_point(|x| x.0 <= a); (k.saturating_sub(24)..k).rev().map(|k| whole[k]).find(|x| a < x.1).map(|x| (x.2, a - x.0)) };
    let mut memo: HashMap<u64, (Is, u64)> = HashMap::new();
    let is: Vec<(Is, u64)> = labels.iter().map(|l| *memo.entry(*l).or_insert_with(|| {
        let from = from(*l); let Some(first) = from.first().copied() else { return (if *l == label::MANY { Is::Place } else { Is::Nothing }, 0) };
        if let Some(a) = from.iter().find(|a| r.name_cells.contains_key(&(**a & !7))) { return (Is::ListName, *a) }
        if let Some((i, a)) = from.iter().find_map(|a| find(*a).map(|i| (i, *a))) { return (Is::Name(i), a) }
        if let Some((o, a)) = from.iter().find_map(|a| object(*a).map(|o| (o.0, *a))) { return (Is::Object(o), a) }
        (Is::Place, first)
    })).collect();
    // names that the save writes itself: values with a name, or 8 bytes that are the hash of a name in the type list
    let tags = own.map(tags).unwrap_or_default(); let mut tag: Vec<u32> = vec![0; save.len()]; for (i, t) in tags.iter().enumerate() { tag[t.offset..t.offset + t.len].fill(i as u32 + 1) }
    let mut written: BTreeMap<usize, &str> = BTreeMap::new(); let mut i = 0; while i + 8 <= save.len() { let h = u64::from_le_bytes(save[i..i + 8].try_into().unwrap()); if let Some(n) = r.hashes.get(&h) { written.insert(i, n); i += 8 } else { i += 1 } }
    // any other text whose hash stands in the save is a label too
    let mut word = vec![false; save.len()]; let mut more: HashSet<u64> = r.hashes.keys().copied().collect(); if let Some(p) = texts { more.extend(String::from_utf8_lossy(&std::fs::read(p).unwrap()).lines().filter_map(|l| u64::from_str_radix(l.split('\t').next()?, 16).ok()).filter(|h| *h > 1 << 40)) }
    let mut i = 0; while i + 8 <= save.len() { if more.contains(&u64::from_le_bytes(save[i..i + 8].try_into().unwrap())) { word[i..i + 8].fill(true); i += 8 } else { i += 1 } }
    let kinds: HashSet<&str> = r.kinds.values().map(|k| k.name.as_str()).collect(); let last = |n: &str| n.rsplit('.').next().unwrap().split('[').next().unwrap().to_string();
    let mut i = 0; let mut near = [0usize; 3]; let mut both = [0usize; 2]; let mut per_type: HashMap<u64, usize> = HashMap::new();
    while i < save.len() {
        let mut j = i + 1; while j < save.len() && is[j].0 == is[i].0 && tag[j] == tag[i] && (is[i].0 == Is::Nothing || is[j].1.wrapping_sub(is[i].1) == (j - i) as u64 || matches!(is[i].0, Is::Name(_))) { j += 1 }
        let name = match is[i].0 { Is::Nothing => "-".into(), Is::Place => "?".into(), Is::Object(o) => format!("{}+{:x}", r.kind_name(o), object(is[i].1).unwrap().1), Is::Name(k) => { let (t, s) = m.name(k); *per_type.entry(t).or_default() += j - i; format!("{}.{s}", r.kind_name(t)) } Is::ListName => format!("(name) {}", r.name_cells[&(is[i].1 & !7)]) };
        let own = tags.get((tag[i] as usize).wrapping_sub(1));
        if let Is::Name(_) = is[i].0 {
            if let Some(t) = own { both[usize::from(last(&t.path) != last(&name))] += 1 }
            // the last name written before the value, within a few bytes: does it say the same?
            else if let Some((_, n)) = written.range(i.saturating_sub(40)..i).rev().find(|(_, n)| !r.by_name.contains_key(**n) && !kinds.contains(**n)) { near[usize::from(last(&name) != *n)] += 1 } else { near[2] += 1 } }
        writeln!(f, "{i}\t{}\t{:x}\t{name}\t{}\t{}", j - i, is[i].1, own.map_or("-".into(), |t| format!("{}.{}", t.class, t.path)), save[i..j.min(i + 8)].iter().map(|x| format!("{x:02x}")).collect::<String>()).unwrap(); i = j;
    }
    println!("{} places of the save hold the hash of a name in the type list; before a value that the live object names: {} say the same, {} another, {} have none near", written.len(), near[0], near[1], near[2]);
    if !tags.is_empty() { println!("{} values have a name in the save itself; where the live object has one too: {} the same, {} another", tags.len(), both[0], both[1]) }
    let row = |name: &str, a: usize, n: usize| { let mut c = [0usize; 7]; for k in a..a + n { let x = match is[k].0 { Is::Name(_) => 0, _ if tag[k] != 0 => 1, _ if word[k] => 2, Is::ListName => 2, Is::Object(_) => 3, Is::Place => 4, Is::Nothing => 5 }; c[x] += 1 } let p = |k: usize| 100.0 * c[k] as f64 / n.max(1) as f64;
        println!("  {name:32} {n:9} bytes: live field {:5.1}%, named by the save {:5.1}%, a name written out {:5.1}%, type and offset {:5.1}%, only the place {:5.1}%, nothing {:5.1}%", p(0), p(1), p(2), p(3), p(4), p(5)) };
    row("all", 0, save.len());
    if let Some(p) = nodes { let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap(); let v = v.as_array().or_else(|| v["nodes"].as_array()).expect("a list of nodes"); let mut v: Vec<_> = v.iter().filter_map(|n| Some((n["size"].as_u64()? as usize, n["offset"].as_u64()? as usize, n["name"].as_str().unwrap_or("").to_string()))).collect(); if v.is_empty() { println!("  no nodes in that file: it needs a list of objects with name, offset, size") } v.sort_unstable(); v.reverse(); for (n, a, name) in v.iter().take(40) { row(name, *a, *n) } }
    let mut of_type: HashMap<u64, (usize, HashSet<u64>)> = HashMap::new(); for (i, x) in is.iter().enumerate() { if let (Is::Object(o), 0) = (x.0, tag[i]) { let e = of_type.entry(o).or_default(); e.0 += 1; e.1.insert(object(x.1).unwrap().1); } }
    let mut v: Vec<_> = of_type.iter().map(|(t, (n, at))| (*n, at.len(), *t)).collect(); v.sort_unstable(); v.reverse(); let known = v.iter().filter(|x| r.line(x.2).iter().any(|t| !r.types[t].fields.is_empty())).count();
    println!("bytes with only type and offset come from {} types, {known} of them with fields of their own; the 12 largest (bytes, offsets, size of the type): {:x?}", v.len(), v.iter().take(12).map(|x| (x.0, x.1, r.types[&x.2].size)).collect::<Vec<_>>()); for (n, at, t) in &v { writeln!(f, "T\t{n}\t{at}\t{}", r.kind_name(*t)).unwrap() }
    println!("{} types give at least one named byte; {:?}", per_type.len(), t0.elapsed());
    if !tags.is_empty() { live(w, r, &tags, save, holder, &mut f); println!("{:?}", t0.elapsed()) }
}
