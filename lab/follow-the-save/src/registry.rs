//! The game's own list of types, when it has one: every type with its name, its parent and its fields. No layout is given;
//! each part is found by what only it can be. An object that is asked for its type answers with a record. The fields of a type
//! are the array whose elements all point back to it. Names are the numbers that are the FNV-1a hash of a text in memory.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use sledgehammer_emu::flow::trace::Trace;
use sledgehammer_emu::frozen::{End, FastSet, World};

#[derive(Clone, Debug, Default)]
pub struct Field { pub name: String, pub place: u32, pub kind: u64, /** The value stands in a block of its own, not in the object. */ pub apart: bool }
#[derive(Clone, Debug, Default)]
pub struct Type { pub name: String, pub parent: u64, pub size: u32, pub fields: Vec<Field> }
/// A kind of value that has no fields: a number, a text, a list, a reference. `inner` is what a list holds or a reference points to.
#[derive(Clone, Debug, Default)]
pub struct Kind { pub name: String, pub size: Option<u32>, pub inner: Option<u64> }
#[derive(Default)]
pub struct Registry {
    /// Type that an empty object with this class table answers with, by the table's place in the program.
    pub tables: BTreeMap<u64, u64>,
    pub types: BTreeMap<u64, Type>,
    pub kinds: BTreeMap<u64, Kind>,
    pub by_name: HashMap<String, u64>,
    /// Where a name stands in the list: address of the 8 bytes, and the text.
    pub name_cells: HashMap<u64, String>,
    pub hashes: HashMap<u64, String>,
    /// Every object in memory that knows its type, as (address, type).
    pub objects: Vec<(u64, u64)>,
    pub layout: Layout,
    name_slot: Option<u64>,
    size_slot: Option<u64>,
}

fn fnv(s: &str) -> u64 { s.bytes().fold(0xCBF2_9CE4_8422_2325, |h, x| (h ^ u64::from(x)).wrapping_mul(0x100_0000_01B3)) }
/// Sizes of values that mean the same in every engine.
fn plain_size(name: &str) -> Option<u32> {
    Some(match name.to_ascii_lowercase().as_str() { "bool" | "int8" | "uint8" | "char" | "byte" => 1, "int16" | "uint16" => 2, "int32" | "uint32" | "float" | "int" => 4, "int64" | "uint64" | "double" => 8, _ => return None })
}

/// Runs a virtual function of an object, without arguments, and returns what it answers. A value of 8 bytes may come back through a place that the caller gives.
fn call(w: &World<'_>, t: &mut Trace<'_>, object: u64, slot: u64) -> Option<u64> {
    let back = w.scratch_at() + 0x800; let table = { let mut b = [0; 8]; t.space.read(object, &mut b).then(|| u64::from_le_bytes(b))? };
    let f = w.u64(table + slot * 8).filter(|f| w.in_code(*f))?; let mut c = t.start(f, [object, back, 0, 0]);
    if t.go(&mut c, 20_000, None, |_, _| {}) != End::Returned { return None }
    if c.gpr[0] == back { let mut b = [0; 8]; t.space.read(back, &mut b).then(|| u64::from_le_bytes(b)) } else { Some(c.gpr[0]) }
}
/// The virtual function that gives the known answer for most of these objects. Each call starts afresh, since some of the others destroy the object.
fn right_slot(w: &World<'_>, t: &mut Trace<'_>, known: &[(u64, u64)], keep: u64) -> Option<(u64, usize)> {
    let known: Vec<_> = known.iter().step_by((known.len() / 300).max(1)).collect(); if known.len() < 3 { return None }
    (0..24).map(|s| (known.iter().filter(|(k, n)| { t.clear(); call(w, t, *k, s).is_some_and(|v| v & keep == *n) }).count(), std::cmp::Reverse(s))).max().filter(|b| b.0 * 10 >= known.len() * 9).map(|b| (b.1.0, b.0))
}
/// Whether this may be a type or another kind of value: an object in writable memory whose first virtual function is code of the program.
pub fn is_kind(w: &World<'_>, p: u64) -> bool { p > 0x10000 && p % 8 == 0 && w.region(p).is_some_and(|r| r.writable) && w.u64(p).and_then(|q| w.u64(q)).is_some_and(|f| w.in_code(f)) }
/// The same, when the answer is a record in the game's own memory.
fn ask(w: &World<'_>, t: &mut Trace<'_>, object: u64, slot: u64) -> Option<u64> {
    call(w, t, object, slot).filter(|r| *r != object && r % 8 == 0 && w.region(*r).is_some_and(|x| x.writable) && !w.is_library(*r))
}
pub fn u32_at(w: &World<'_>, a: u64) -> Option<u32> { w.u64(a & !7).map(|v| (v >> (a % 8 * 8)) as u32) }
/// A list of pointers with its room and its length: address, two 32-bit numbers.
pub fn list(w: &World<'_>, at: u64) -> Vec<u64> {
    let (Some(a), Some(n)) = (w.u64(at), w.u64(at + 8)) else { return vec![] }; let (room, count) = (n as u32, (n >> 32) as u32);
    if a == 0 || a % 8 != 0 || count == 0 || count > room || room > 20_000 { return vec![] }
    (0..u64::from(count)).map(|i| w.u64(a + i * 8).unwrap_or(0)).collect()
}
/// The place with the most votes; the first of them when several have as many.
pub fn vote(places: impl Iterator<Item = u64>, count: impl Fn(u64) -> usize) -> (usize, u64) { places.map(|p| (count(p), std::cmp::Reverse(p))).max().map_or((0, 0), |v| (v.0, v.1.0)) }
pub fn step8(to: u64) -> impl Iterator<Item = u64> { (0..to / 8).map(|i| i * 8) }

/// Every place in writable memory that starts with one of these class tables, as (address, table).
fn objects(w: &World<'_>, tables: &BTreeMap<u64, u64>) -> Vec<(u64, u64)> {
    let keys: FastSet<u64> = tables.keys().map(|t| w.base + t).collect(); let end = tables.keys().last().map_or(0, |x| w.base + x); let mut out = vec![]; let mut b = vec![0u8; 1 << 20];
    for g in w.source().regions().iter().filter(|g| g.writable) { let mut at = g.start; while at < g.start + g.len {
        let n = (g.start + g.len - at).min(1 << 20) as usize;
        if w.source().read(at, &mut b[..n]) { for (i, v) in b[..n].chunks_exact(8).enumerate() { let v = u64::from_le_bytes(v.try_into().unwrap()); if v > w.base && v <= end && keys.contains(&v) { out.push((at + i as u64 * 8, v - w.base)) } } }
        at += n as u64;
    } }
    out
}

/// Places of the parts in a type's record and in a field's.
#[derive(Default, Debug, Clone)]
pub struct Layout { pub parent: u64, pub fields: u64, pub kind: u64, pub back: u64 }

impl Registry {
    #[allow(clippy::too_many_lines)]
    pub fn read(w: &World<'_>, lists: &[String], save: &[u8]) -> Self {
        let t0 = std::time::Instant::now(); let mut all: Vec<u64> = lists.iter().flat_map(|l| table_list(l)).collect(); all.sort_unstable(); all.dedup();
        let mut t = Trace::new(w, false); let mut tables = BTreeMap::new(); let blank = w.scratch_at();
        for &table in &all { t.clear(); t.space.write(blank, &(w.base + table).to_le_bytes()); if let Some(r) = ask(w, &mut t, blank, 0) { tables.insert(table, r); } }
        let mut records: BTreeSet<u64> = tables.values().copied().collect();
        // the fields of a type: a list whose elements all point back to the type
        let mut votes: HashMap<(u64, u64), (usize, usize)> = HashMap::new();
        for &r in &records { for at in step8(0x100) { let l = list(w, r + at); if l.is_empty() || l.iter().any(|e| *e < 0x10000 || e % 8 != 0) { continue } for back in step8(0x40) { if l.iter().all(|e| w.u64(e + back) == Some(r)) { let v = votes.entry((at, back)).or_default(); v.0 += 1; v.1 += l.len() } } } }
        let mut top: Vec<_> = votes.iter().map(|(k, v)| (v.0, v.1, std::cmp::Reverse(*k))).collect(); top.sort_unstable(); top.reverse();
        println!("{} tables, {} answer with a record, {} records; lists that point back (records, elements, (place, pointer back)): {:x?}", all.len(), tables.len(), records.len(), top.iter().take(4).map(|x| (x.0, x.1, x.2.0)).collect::<Vec<_>>());
        let Some(&(_, _, std::cmp::Reverse((at, back)))) = top.first() else { println!("no fields found"); return Self { tables, ..Self::default() } };
        let mut y = Layout { fields: at, back, ..Layout::default() };
        let elements_of = |r: u64| -> Vec<u64> { list(w, r + at).into_iter().filter(|e| w.u64(e + back) == Some(r)).collect() };
        let is_kind = |p: u64| is_kind(w, p);
        y.parent = vote(step8(0x100), |p| records.iter().filter(|r| w.u64(**r + p).is_some_and(|x| x != **r && (records.contains(&x) || !elements_of(x).is_empty()))).count()).1;
        let some: Vec<u64> = records.iter().flat_map(|r| elements_of(*r)).collect();
        y.kind = vote(step8(0x40).filter(|p| *p != back), |p| some.iter().filter(|e| w.u64(**e + p).is_some_and(is_kind)).count()).1;
        // an object knows best what it is: one of a class made by a script has the table of its parent. Which virtual function says so?
        let found = objects(w, &tables); let comes_from = |mut r: u64, native: u64| { for _ in 0..40 { if r == native { return true } match w.u64(r + y.parent) { Some(p) if p != 0 && p != r => r = p, _ => return false } } false };
        let mut seen: HashMap<u64, u32> = HashMap::new(); let sample: Vec<(u64, u64)> = found.iter().copied().filter(|o| { let n = seen.entry(o.1).or_default(); *n += 1; *n <= 4 }).collect();
        let own: Vec<usize> = (0..6).map(|slot| { let mut n = 0; for (k, o) in sample.iter().enumerate() { if k % 64 == 0 { t.clear() } let native = tables[&o.1]; n += usize::from(ask(w, &mut t, o.0, slot).is_some_and(|r| r != native && is_kind(r) && comes_from(r, native))) } n }).collect();
        let slot = (0..own.len()).max_by_key(|s| (own[*s], std::cmp::Reverse(*s))).filter(|s| own[*s] > 0); let mut placed = Vec::with_capacity(found.len()); let mut exact = 0;
        for (k, (at, table)) in found.iter().enumerate() { if k % 4096 == 0 { t.clear() } let native = tables[table]; let real = slot.and_then(|s| ask(w, &mut t, *at, s as u64)).filter(|r| *r != native && is_kind(*r) && comes_from(*r, native)); exact += usize::from(real.is_some()); placed.push((*at, real.unwrap_or(native))) }
        let before = records.len(); records.extend(placed.iter().map(|o| o.1));
        println!("{} objects of these classes in memory; a more exact type of their own, per virtual function (of {} tried): {own:?}; {exact} objects have one, {} new types; {:?}", found.len(), sample.len(), records.len() - before, t0.elapsed());
        // everything that types, fields and lists point to, and their names; twice, since lists are told by their names
        let mut kinds: BTreeSet<u64> = BTreeSet::new(); let mut open: Vec<u64> = records.iter().copied().collect(); let mut hashes: HashMap<u64, String> = HashMap::new(); let (mut kname, mut rname, mut ename, mut inner) = (0, 0, 0, None); let mut asked: BTreeSet<u64> = BTreeSet::new(); let mut called: HashMap<u64, u64> = HashMap::new(); let mut name_slot = None;
        for round in 0..4 {
            while let Some(r) = open.pop() {
                let mut to: Vec<u64> = w.u64(r + y.parent).filter(|_| records.contains(&r)).into_iter().collect(); to.extend(elements_of(r).iter().filter_map(|e| w.u64(e + y.kind))); if let (Some(i), true) = (inner, kinds.contains(&r)) { to.extend(w.u64(r + i)) }
                for k in to { if is_kind(k) && !records.contains(&k) && !kinds.contains(&k) { if elements_of(k).is_empty() { kinds.insert(k); } else { records.insert(k); } open.push(k) } }
            }
            let elements: Vec<u64> = records.iter().flat_map(|r| elements_of(*r)).collect();
            let mut wanted: HashMap<u64, Option<String>> = HashMap::new();
            for a in records.iter().chain(&kinds).chain(&elements) { if asked.insert(*a) { for i in 1..8 { if let Some(v) = w.u64(a + i * 8).filter(|v| *v > 1 << 40 && !hashes.contains_key(v)) { wanted.insert(v, None); } } } }
            if let Some(s) = name_slot { for k in &kinds { if !called.contains_key(k) { t.clear(); let h = call(w, &mut t, *k, s).unwrap_or(0); called.insert(*k, h); if h > 1 << 40 && !hashes.contains_key(&h) { wanted.insert(h, None); } } } }
            if wanted.is_empty() { break }
            let (texts, n) = names_of(w, &mut wanted); hashes.extend(wanted.into_iter().filter_map(|(h, n)| n.map(|n| (h, n))));
            let named = |a: u64, p: u64| w.u64(a + p).is_some_and(|x| hashes.contains_key(&x)); let places = || step8(0x40).skip(1);
            let rn; let en; let kn; (rn, rname) = vote(places(), |p| records.iter().filter(|a| named(**a, p)).count()); (en, ename) = vote(places(), |p| elements.iter().filter(|a| named(**a, p)).count()); (kn, kname) = vote(places(), |p| kinds.iter().filter(|a| named(**a, p)).count());
            // a type may have two names; the one that the save writes counts
            let count = |p: u64| records.iter().filter(|a| named(**a, p)).count(); let places: Vec<u64> = places().filter(|p| count(*p) * 10 >= rn * 9).collect();
            if places.len() > 1 && !save.is_empty() { let there: FastSet<u64> = (0..save.len().saturating_sub(7)).map(|i| u64::from_le_bytes(save[i..i + 8].try_into().unwrap())).filter(|v| hashes.contains_key(v)).collect();
                let used: Vec<(usize, std::cmp::Reverse<u64>)> = places.iter().map(|p| (records.iter().filter(|a| w.u64(**a + p).is_some_and(|h| there.contains(&h))).count(), std::cmp::Reverse(*p))).collect(); if round == 0 { println!("types have {} names; so many of each stand in the save: {used:x?}", places.len()) } rname = used.iter().max().unwrap().1.0 }
            println!("round {round}: {texts} texts read, {n} numbers are the hash of one; named: {rn} of {} types, {en} of {} fields, {kn} of {} other kinds; {:?}", records.len(), elements.len(), kinds.len(), t0.elapsed());
            // the virtual function that tells a type's name tells it for every kind
            if name_slot.is_none() { let known: Vec<(u64, u64)> = records.iter().filter(|a| named(**a, rname)).map(|a| (*a, w.u64(a + rname).unwrap())).collect(); let s = right_slot(w, &mut t, &known, u64::MAX); println!("  virtual function that tells the name, and for how many of up to 300 types it is right: {s:?}"); name_slot = s.map(|s| s.0); }
            // a kind called `array:X` points to the kind called `X`
            let hash = |k: u64| called.get(&k).copied().filter(|h| hashes.contains_key(h)).or_else(|| w.u64(k + kname)); let lists: Vec<(u64, u64)> = kinds.iter().filter_map(|k| hash(*k).and_then(|h| hashes.get(&h)).and_then(|n| n.split_once(':')).map(|(_, x)| (*k, fnv(x.rsplit(',').next().unwrap())))).collect();
            let (n, i) = vote(step8(0x80).skip(1), |p| lists.iter().filter(|(k, h)| w.u64(k + p).filter(|q| is_kind(*q)).is_some_and(|q| hash(q) == Some(*h) || w.u64(q + rname) == Some(*h))).count());
            if n > 0 { if inner != Some(i) { println!("  {n} of {} kinds with an inner kind point to it at +{i:x}", lists.len()) } inner = Some(i); } open = kinds.iter().copied().collect();
        }
        // not every record that an object answers with is a type: those have a name
        let before = records.len(); records.retain(|r| w.u64(r + rname).is_some_and(|h| hashes.contains_key(&h))); tables.retain(|_, r| records.contains(r)); let n = placed.len(); placed.retain(|o| records.contains(&o.1)); println!("{} records without a name are no types; {} objects with them", before - records.len(), n - placed.len());
        let fields: BTreeMap<u64, Vec<u64>> = records.iter().map(|r| (*r, elements_of(*r))).collect(); let elements: Vec<u64> = fields.values().flatten().copied().collect();
        // the value's place in the object: the 32-bit number that differs from field to field within a type
        let place = vote((0..16).map(|i| i * 4).filter(|p| [back, y.kind, ename].iter().all(|q| p & !7 != *q)), |p| fields.values().filter(|l| l.len() > 2).filter(|l| { let x: Vec<u32> = l.iter().filter_map(|e| u32_at(w, e + p)).collect(); let s: BTreeSet<_> = x.iter().collect(); s.len() * 10 >= x.len() * 9 && x.iter().all(|o| *o < 1 << 20) }).count()).1;
        // the object's size: past its last field, not far past it, and not less than the parent's
        let last = |l: &[u64]| l.iter().filter_map(|e| u32_at(w, e + place)).max().unwrap_or(0);
        let size = vote((4..64).map(|i| i * 4), |p| fields.iter().filter(|(r, l)| { let s = u32_at(w, **r + p).unwrap_or(0); let up = w.u64(**r + y.parent).filter(|x| records.contains(x)).and_then(|x| u32_at(w, x + p)).unwrap_or(0); s > last(l) && s >= up && s % 4 == 0 && s <= last(l).max(up) + 1024 }).count()).1;
        // a mark that all fields carry whose place lies past the object, and no other mark is as rare: those stand in a block of their own
        let past: BTreeSet<u64> = fields.iter().flat_map(|(r, l)| { let s = u32_at(w, r + size).unwrap_or(0); l.iter().filter(move |e| u32_at(w, **e + place).unwrap_or(0) >= s).copied() }).collect();
        let bit = if past.len() < 3 { None } else { (0..(back.max(y.kind).max(ename).max(place & !7) + 16) * 8).filter(|b| ![back, y.kind, ename].contains(&(b / 64 * 8)) && !(place * 8..place * 8 + 32).contains(b)).map(|b| { let on = |e: &u64| w.u64(e + b / 64 * 8).is_some_and(|v| v >> (b % 64) & 1 != 0); (past.iter().filter(|e| on(e)).count(), std::cmp::Reverse(elements.iter().filter(|e| on(e)).count()), b) }).max().filter(|v| v.0 * 100 >= past.len() * 99) };
        println!("{} types, {} fields, {} other kinds; in a type: name +{rname:x}, size +{size:x}; in a field: name +{ename:x}, place +{place:x}; {y:x?}", records.len(), elements.len(), kinds.len());
        println!("{} fields lie past their object; mark of a value kept apart (such fields with it, all fields with it, bit): {bit:x?}", past.len());
        let text = |a: u64, p: u64| w.u64(a + p).and_then(|h| hashes.get(&h)).cloned().unwrap_or_default();
        let kind_text = |k: u64| called.get(&k).and_then(|h| hashes.get(h)).cloned().unwrap_or_else(|| text(k, kname));
        // which virtual function tells the size: the one that is right for types, whose size is known
        let known: Vec<(u64, u64)> = records.iter().filter_map(|r| u32_at(w, r + size).filter(|s| *s > 0).map(|s| (*r, u64::from(s)))).collect(); let slot = right_slot(w, &mut t, &known, 0xFFFF_FFFF);
        let sizes: BTreeMap<u64, u32> = slot.map_or(BTreeMap::new(), |s| kinds.iter().filter_map(|k| { t.clear(); call(w, &mut t, *k, s.0).map(|v| v as u32).filter(|v| (1..1 << 20).contains(v)).map(|v| (*k, v)) }).collect());
        let plain: Vec<bool> = kinds.iter().filter_map(|k| plain_size(&kind_text(*k)).map(|n| sizes.get(k) == Some(&n))).collect();
        println!("virtual function that tells the size: {slot:?}; {} of {} kinds answer, {} of {} plain ones as expected; {:?}", sizes.len(), kinds.len(), plain.iter().filter(|p| **p).count(), plain.len(), t0.elapsed());
        let apart = |e: u64| bit.is_some_and(|(_, _, b)| w.u64(e + b / 64 * 8).is_some_and(|v| v >> (b % 64) & 1 != 0));
        let types: BTreeMap<u64, Type> = fields.iter().map(|(r, l)| (*r, Type { name: text(*r, rname), parent: w.u64(r + y.parent).filter(|p| records.contains(p)).unwrap_or(0), size: u32_at(w, r + size).unwrap_or(0),
            fields: l.iter().map(|e| Field { name: text(*e, ename), place: u32_at(w, e + place).unwrap_or(0), kind: w.u64(e + y.kind).unwrap_or(0), apart: apart(*e) }).collect() })).collect();
        let kinds: BTreeMap<u64, Kind> = kinds.iter().map(|k| { let name = kind_text(*k); (*k, Kind { size: sizes.get(k).copied().or_else(|| plain_size(&name)), inner: inner.filter(|_| name.contains(':') || name.starts_with('[')).and_then(|i| w.u64(k + i)).filter(|i| is_kind(*i)), name }) }).collect();
        let mut by_name: HashMap<String, u64> = HashMap::new(); for (r, t) in &types { if !t.name.is_empty() { by_name.entry(t.name.clone()).or_insert(*r); } }
        let mut name_cells = HashMap::new(); for (r, l) in &fields { for (a, p) in l.iter().map(|e| (*e, ename)).chain([(*r, rname)]) { let n = text(a, p); if !n.is_empty() { name_cells.insert(a + p, n); } } }
        Self { tables, types, kinds, by_name, name_cells, hashes, objects: placed, layout: y, name_slot, size_slot: slot.map(|s| s.0) }
    }
    pub fn save(&self, path: &str) {
        let x = |a: u64| format!("{a:x}");
        let v = serde_json::json!({
            "tables": self.tables.iter().map(|(t, r)| (x(*t), serde_json::json!(x(*r)))).collect::<serde_json::Map<_, _>>(),
            "types": self.types.iter().map(|(r, t)| (x(*r), serde_json::json!({ "name": t.name, "parent": x(t.parent), "size": t.size, "fields": t.fields.iter().map(|f| serde_json::json!([f.name, f.place, x(f.kind), f.apart])).collect::<Vec<_>>() }))).collect::<serde_json::Map<_, _>>(),
            "kinds": self.kinds.iter().map(|(k, n)| (x(*k), serde_json::json!([n.name, n.size, n.inner.map(x)]))).collect::<serde_json::Map<_, _>>() });
        std::fs::write(path, serde_json::to_vec(&v).unwrap()).unwrap();
    }
    /// Adds kinds of value that only functions use.
    pub fn add_kinds(&mut self, w: &World<'_>, kinds: impl Iterator<Item = u64>) {
        let mut t = Trace::new(w, false); for k in kinds { if self.types.contains_key(&k) || self.kinds.contains_key(&k) { continue } let mut ask = |s: Option<u64>| s.and_then(|s| { t.clear(); call(w, &mut t, k, s) });
            let size = ask(self.size_slot).map(|v| v as u32).filter(|v| (1..1 << 20).contains(v)); let name = ask(self.name_slot).and_then(|h| self.hashes.get(&h).cloned()).unwrap_or_default(); self.kinds.insert(k, Kind { name, size, inner: None }); }
    }
    pub fn size(&self, kind: u64) -> Option<u32> { self.types.get(&kind).map(|t| t.size).filter(|s| *s > 0).or_else(|| self.kinds.get(&kind).and_then(|k| k.size)) }
    pub fn kind_name(&self, k: u64) -> &str { self.types.get(&k).map(|t| t.name.as_str()).or_else(|| self.kinds.get(&k).map(|k| k.name.as_str())).unwrap_or("") }
    /// The type and its parents, the type first.
    pub fn line(&self, mut r: u64) -> Vec<u64> { let mut v = vec![]; while self.types.contains_key(&r) && !v.contains(&r) { v.push(r); r = self.types[&r].parent } v }
}

/// Addresses of class tables in a list: `tables` or `vtables` of classes-without-rtti, or every "class HEX" of a list by fields.py.
fn table_list(path: &str) -> Vec<u64> {
    let b = std::fs::read(path).unwrap();
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
        let mut out: Vec<u64> = v["tables"].as_object().map(|o| o.keys().filter_map(|k| k.parse().ok()).collect()).unwrap_or_default();
        out.extend(v["vtables"].as_array().into_iter().flatten().filter_map(|v| v["rva"].as_u64())); return out;
    }
    let s = String::from_utf8_lossy(&b).into_owned(); let mut out: Vec<u64> = vec![]; let mut words = s.split_whitespace();
    while let Some(x) = words.next() { if x == "class" { if let Some(Ok(v)) = words.next().map(|h| u64::from_str_radix(h, 16)) { out.push(v) } } }
    out.sort_unstable(); out.dedup(); out
}

/// Reads every text in memory and keeps those whose FNV-1a hash is wanted. Returns how many texts there were and how many were wanted.
pub fn names_of(w: &World<'_>, wanted: &mut HashMap<u64, Option<String>>) -> (usize, usize) {
    use std::sync::{atomic::{AtomicUsize, Ordering}, Mutex};
    const PART: u64 = 1 << 20; const LONGEST: usize = 250;
    let parts: Vec<(u64, usize)> = w.source().regions().iter().flat_map(|r| (0..(r.len as u64).div_ceil(PART)).map(move |i| (r.start + i * PART, (r.len as u64 - i * PART).min(PART + LONGEST as u64) as usize))).collect();
    let next = AtomicUsize::new(0); let texts = AtomicUsize::new(0); let hits = Mutex::new(vec![]); let keys: FastSet<u64> = wanted.keys().copied().collect();
    std::thread::scope(|s| { for _ in 0..4 { s.spawn(|| {
        let mut b = vec![]; let mut mine = vec![]; let mut n = 0;
        loop {
            let Some(&(at, len)) = parts.get(next.fetch_add(1, Ordering::Relaxed)) else { break }; b.resize(len, 0); if !w.source().read(at, &mut b) { continue }
            let mut i = 0;
            while i < len {
                if !(0x20..0x7F).contains(&b[i]) { i += 1; continue }
                let from = i; while i < len && (0x20..0x7F).contains(&b[i]) { i += 1 } if i - from > LONGEST { continue } n += 1;
                // the byte before a text may look like a letter too
                for k in from..i.min(from + 8) { let mut h = 0xCBF2_9CE4_8422_2325u64; for x in &b[k..i] { h = (h ^ u64::from(*x)).wrapping_mul(0x100_0000_01B3) } if keys.contains(&h) { mine.push((h, String::from_utf8_lossy(&b[k..i]).into_owned())) } }
            }
        }
        texts.fetch_add(n, Ordering::Relaxed); hits.lock().unwrap().extend(mine);
    }); } });
    let mut found = 0; for (h, s) in hits.into_inner().unwrap() { let e = wanted.get_mut(&h).unwrap(); if e.is_none() { found += 1; *e = Some(s) } }
    (texts.into_inner(), found)
}
