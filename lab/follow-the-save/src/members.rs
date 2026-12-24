//! Names for members that a game never put on its list of fields. Types that scripts can use also list functions by name, such as
//! getters. Each one without parameters is run on live objects in the copy, and the bytes it answers are followed back: the
//! member that `GetArmor` copies out is the armor. Nothing is said here about the layout; it is found like the rest of the list.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use sledgehammer_emu::flow::{label, trace::Trace};
use sledgehammer_emu::frozen::{End, World};

use crate::registry::{is_kind, list, names_of, step8, u32_at, vote, Registry};

/// A member that a function of the game reads. `way` holds the places of the pointers that lead to it from the object.
#[derive(Clone, Debug)]
pub struct Member { pub ty: u64, pub name: String, pub way: Vec<u64>, pub at: u64, pub len: u32, /** The answer is the member itself, not something worked out from it. */ pub same: bool, pub objects: u32 }
struct Function { owner: u64, /** The list it stands in: methods and static functions have one each. */ place: u64, name: String, result: Option<u64>, given: bool, number: u32, code: u64 }

const FAR: u64 = 0x140;
const OBJECTS: usize = 6;

/// Every run of code pointers (and gaps) in the program's data, as (start, count).
fn runs(w: &World<'_>, least: usize) -> Vec<(u64, usize)> {
    let mut out = vec![]; for &(a, z) in w.globals() { let mut from = a; let mut last = 0; let mut n = 0; let mut at = a;
        while at < z { let v = w.u64(at).unwrap_or(1); if v != 0 && !w.in_code(v) { if n >= least { out.push((from, ((last - from) / 8 + 1) as usize)) } n = 0; from = at + 8; } else if v != 0 { if n == 0 { from = at } n += 1; last = at; } at += 8; }
        if n >= least { out.push((from, ((last - from) / 8 + 1) as usize)) } }
    out
}

fn functions(w: &World<'_>, r: &mut Registry) -> Vec<Function> {
    let y = r.layout.clone(); let fields: BTreeSet<u64> = r.types.keys().flat_map(|t| list(w, t + y.fields)).collect(); let mut votes: BTreeMap<u64, (usize, BTreeMap<u64, usize>)> = BTreeMap::new();
    let elements = |t: u64, at: u64| -> Vec<u64> { let l = list(w, t + at); if l.iter().any(|e| *e < 0x10000 || e % 8 != 0 || fields.contains(e)) { vec![] } else { l } };
    for t in r.types.keys() { for at in step8(0x200).filter(|a| *a != y.fields) { let l = elements(*t, at); if l.is_empty() { continue } for back in step8(FAR) { if l.iter().all(|e| w.u64(e + back) == Some(*t)) { let v = votes.entry(back).or_default(); v.0 += l.len(); *v.1.entry(at).or_default() += l.len(); } } } }
    let Some((back, (n, places))) = votes.iter().max_by_key(|v| (v.1.0, std::cmp::Reverse(*v.0))) else { println!("no functions on the list of types"); return vec![] }; let back = *back;
    let places: Vec<u64> = places.iter().filter(|p| *p.1 * 200 > *n).map(|p| *p.0).collect(); let mut all: BTreeMap<u64, (u64, u64)> = BTreeMap::new(); for t in r.types.keys() { for at in &places { for e in elements(*t, *at) { if w.u64(e + back) == Some(*t) { all.insert(e, (*t, *at)); } } } }
    let e: Vec<u64> = all.keys().copied().collect(); let some: Vec<u64> = e.iter().step_by((e.len() / 4000).max(1)).copied().collect();
    let field = |f: u64| f > 0x10000 && f % 8 == 0 && w.region(f).is_some_and(|g| g.writable) && w.u64(f + y.kind).is_some_and(|k| is_kind(w, k));
    // two names: the short one is what scripts call it
    let mut wanted: HashMap<u64, Option<String>> = HashMap::new(); for a in &e { for p in step8(0x40).skip(1) { if let Some(v) = w.u64(a + p).filter(|v| *v > 1 << 40) { wanted.insert(v, r.hashes.get(&v).cloned()); } } } names_of(w, &mut wanted);
    let text = |a: u64, p: u64| w.u64(a + p).and_then(|h| wanted.get(&h)).and_then(Option::as_deref); let named: Vec<(u64, usize, usize)> = step8(0x40).skip(1).map(|p| (p, e.iter().filter(|a| text(**a, p).is_some()).count(), e.iter().filter_map(|a| text(*a, p)).map(str::len).sum())).collect();
    let most = named.iter().map(|n| n.1).max().unwrap_or(0); let Some(name) = named.iter().filter(|n| n.1 * 10 >= most * 9 && n.1 > 0).min_by_key(|n| n.2).map(|n| n.0) else { println!("functions without names"); return vec![] };
    let result = vote(step8(FAR).filter(|p| *p != back), |p| some.iter().filter(|a| w.u64(**a + p).is_some_and(field)).count());
    let lists: Vec<u64> = step8(back).filter(|p| { let (mut n, mut bad) = (0, 0); for a in &some { let l = list(w, a + p); if !l.is_empty() { if l.iter().all(|f| field(*f)) { n += 1 } else { bad += 1 } } } n * 100 > some.len() && bad * 20 < n }).collect();
    println!("{} functions of {} types; in a type at {places:x?}; in a function: type +{back:x}, name +{name:x} ({most} named), result +{:x} (in {} of {} looked at), lists of parameters and the like {lists:x?}", e.len(), all.values().map(|v| v.0).collect::<BTreeSet<_>>().len(), result.1, result.0, some.len());
    // the native code: a pointer in the record, or a number that counts through a long table of code pointers
    let code = vote(step8(FAR), |p| { let v: BTreeSet<u64> = some.iter().filter_map(|a| w.u64(a + p)).filter(|v| w.in_code(*v)).collect(); if v.len() * 20 > some.len() { v.len() } else { 0 } });
    let numbers: Vec<(usize, u64, u32)> = (0..FAR / 4).map(|i| i * 4).filter_map(|p| { let v: Vec<u32> = e.iter().filter_map(|a| u32_at(w, a + p)).filter(|v| *v != 0 && *v < 1 << 20).collect(); let d: BTreeSet<u32> = v.iter().copied().collect(); let top = *d.last()?; (d.len() * 20 > e.len() && d.len() * 20 >= v.len() * 19 && (top as usize) < e.len() * 8 + 64).then_some((d.len(), p, top)) }).collect();
    let number = numbers.iter().max().copied(); println!("  code: pointer in the record {:x?}; numbers that differ from function to function (how many, place, largest): {numbers:x?}", (code.0 > 0).then_some(code));
    let mut out: Vec<Function> = all.iter().map(|(a, t)| Function { owner: t.0, place: t.1, name: text(*a, name).unwrap_or("").to_string(), result: w.u64(a + result.1).filter(|f| field(*f)).and_then(|f| w.u64(f + y.kind)), given: lists.iter().any(|p| u32_at(w, a + p + 12).is_some_and(|n| n > 0)), number: number.and_then(|n| u32_at(w, a + n.1).filter(|v| *v <= n.2)).unwrap_or(0), code: if code.0 > 0 { w.u64(a + code.1).filter(|v| w.in_code(*v)).unwrap_or(0) } else { 0 } }).collect();
    r.add_kinds(w, out.iter().filter_map(|f| f.result).collect::<BTreeSet<_>>().into_iter()); let r = &*r;
    if code.0 == 0 { if number.is_none() { println!("  no way to native code found"); return vec![] }
        // each list may count through a table of its own; the right start is the one with which functions answer as many bytes as their result has
        for place in &places {
            let used: BTreeSet<u32> = out.iter().filter(|f| f.place == *place).map(|f| f.number).filter(|n| *n != 0).collect(); let Some(top) = used.last().copied() else { continue }; let runs = runs(w, (used.len() * 9 / 10).max(3)); let mut starts: BTreeSet<u64> = BTreeSet::new();
            for (s, k) in &runs { for d in 0..=4u64 { starts.insert(s.wrapping_sub(d * 8)); starts.insert(s + d * 8); starts.insert((s + (*k as u64 + d) * 8).wrapping_sub(u64::from(top) * 8 + 8)); } let first = u64::from(*used.first().unwrap()); starts.insert(s.wrapping_sub(first * 8)); }
            let mut best = (0, 0, 0u64); let few: Vec<usize> = (0..out.len()).filter(|i| out[*i].place == *place && out[*i].number != 0 && out[*i].result.is_some() && !out[*i].given).collect(); let few: Vec<usize> = few.iter().step_by((few.len() / 400).max(1)).copied().collect();
            for s in starts { if used.iter().filter(|n| w.u64(s.wrapping_add(u64::from(**n) * 8)).is_some_and(|c| w.in_code(c))).count() * 10 < used.len() * 9 { continue }
                let (mut right, mut wrong) = (0, 0); let mut t = Trace::new(w, true); for i in &few { let f = &out[*i]; let Some(k) = f.result.and_then(|k| r.size(k)) else { continue }; let c = w.u64(s + u64::from(f.number) * 8).unwrap_or(0); if !w.in_code(c) { continue } match answer(w, &mut t, c, w.scratch_at() + 0x4000, 20_000) { Some(a) if a.wrote > 0 => if a.wrote == k as usize { right += 1 } else { wrong += 1 }, _ => {} } }
                if (right, usize::MAX - wrong) > (best.0, usize::MAX - best.1) { best = (right, wrong, s) } }
            println!("  list +{place:x}: {} functions with a number up to {top}, {} long tables of code pointers; the best start +{:x}: on an empty object {} functions answer with as many bytes as their result has, {} with another number", used.len(), runs.len(), best.2.wrapping_sub(w.base), best.0, best.1);
            if best.0 > 0 { for f in out.iter_mut().filter(|f| f.place == *place && f.number != 0) { f.code = w.u64(best.2 + u64::from(f.number) * 8).filter(|c| w.in_code(*c)).unwrap_or(0) } }
        } }
    out
}

struct Answer { bytes: [u8; 64], labels: [u64; 64], /** Bytes from the first on that were written. */ wrote: usize }
/// Runs a native function the way scripts do: object, frame, place for the answer. It has no parameters, so the frame holds only where the script stands.
fn answer(w: &World<'_>, t: &mut Trace<'_>, code: u64, object: u64, budget: u64) -> Option<Answer> {
    const MARK: u8 = 0xA5; let s = w.scratch_at(); let (frame, script, out) = (s + 0x1000, s + 0x2000, s + 0x3000);
    t.clear(); t.space.write(frame, &script.to_le_bytes()); t.space.write(out, &[MARK; 64]); let mut c = t.start(code, [object, frame, out, 0]); if t.go(&mut c, budget, None, |_, _| {}) != End::Returned { return None }
    let mut a = Answer { bytes: [0; 64], labels: [0; 64], wrote: 0 }; t.space.read(out, &mut a.bytes); let ta = t.taint.as_ref().unwrap(); for i in 0..64 { a.labels[i] = ta.get(out + i as u64, &t.space) }
    a.wrote = (0..64).rev().find(|i| a.bytes[*i] != MARK || a.labels[*i] != 0).map_or(0, |i| i + 1); Some(a)
}

/// The way from the object to a cell: in the object itself, or behind one to three pointers.
fn way(w: &World<'_>, t: &Trace<'_>, object: u64, size: u64, cell: u64) -> Option<(Vec<u64>, u64)> {
    let mut steps = vec![]; let mut a = cell; let ta = t.taint.as_ref().unwrap();
    for _ in 0..4 { if (object..object + size).contains(&a) { steps.push(a - object); steps.reverse(); let at = steps.pop().unwrap(); return Some((steps, at)) }
        let x = ta.access.get(&a)?; let p = x.pointer; if p == 0 || p == a { return None } let to = w.u64(p)?; if a < to || a - to > 0x10000 { return None } steps.push(a - to); a = p; }
    None
}

pub fn members(w: &World<'_>, r: &mut Registry) -> Vec<Member> {
    let t0 = std::time::Instant::now(); let functions = functions(w, r); let r = &*r; if functions.is_empty() { return vec![] }
    let mut of: HashMap<u64, Vec<u64>> = HashMap::new(); let mut lines: HashMap<u64, Vec<u64>> = HashMap::new(); for (at, ty) in &r.objects { for t in lines.entry(*ty).or_insert_with(|| r.line(*ty)) { let v = of.entry(*t).or_default(); if v.len() < OBJECTS { v.push(*at) } } }
    let ty_of: HashMap<u64, u64> = r.objects.iter().copied().collect(); let mut t = Trace::new(w, true); let mut out = vec![]; let mut c = [0usize; 7];
    for f in &functions {
        if f.code == 0 { c[0] += 1; continue } let Some(k) = f.result.filter(|_| !f.given) else { c[1] += 1; continue }; let Some(objects) = of.get(&f.owner) else { c[2] += 1; continue };
        let size = r.size(k).unwrap_or(8).min(64) as usize; let mut seen: BTreeMap<(Vec<u64>, u64, u32, bool), u32> = BTreeMap::new(); let mut returned = 0;
        for o in objects { let Some(a) = answer(w, &mut t, f.code, *o, 200_000) else { continue }; returned += 1;
            let cells: Vec<Vec<u64>> = (0..size).map(|i| t.taint.as_ref().unwrap().labels.list(a.labels[i]).into_iter().filter(|x| x & label::VIA == 0 && w.region(*x).is_some_and(|g| g.writable)).collect()).collect(); let Some(first) = cells[0].first().copied() else { continue }; let room = u64::from(r.types.get(&ty_of[o]).map_or(0, |t| t.size));
            // the same bytes in the same order, or one value worked out from the cells of a single member
            let n = (0..size).take_while(|i| cells[*i] == [first + *i as u64]).count(); let mut b = vec![0; n]; let same = n > 0 && w.read(first, &mut b) && b == a.bytes[..n];
            let (from, len, same) = if same && (n == size || n >= 8) { (first, n as u32, true) } else { let all: BTreeSet<u64> = cells.iter().flatten().copied().collect(); let (Some(x), Some(z)) = (all.first(), all.last()) else { continue }; if z - x >= 8 || a.labels[..size].contains(&label::MANY) { continue } (*x, (z - x + 1) as u32, false) };
            if let Some((steps, at)) = way(w, &t, *o, room, from) { *seen.entry((steps, at, len, same)).or_default() += 1 } }
        if returned == 0 { c[3] += 1; continue }
        let Some(((steps, at, len, same), n)) = seen.into_iter().max_by_key(|s| (s.1, s.0.3)) else { c[4] += 1; continue }; c[if same { 5 } else { 6 }] += 1;
        out.push(Member { ty: f.owner, name: f.name.clone(), way: steps, at, len, same, objects: n });
    }
    println!("{} functions: {} without native code, {} with parameters or without a result, {} without a live object, {} did not return, {} answer from elsewhere; {} answer with a member itself, {} with something worked out from one member; {:?}", functions.len(), c[0], c[1], c[2], c[3], c[4], c[5], c[6], t0.elapsed());
    let places: BTreeSet<(u64, &Vec<u64>, u64)> = out.iter().map(|m| (m.ty, &m.way, m.at)).collect(); let known: usize = places.iter().filter(|p| p.1.is_empty() && r.types[&p.0].fields.iter().any(|f| !f.apart && u64::from(f.place) == p.2)).count();
    println!("{} different members of {} types, {} of them behind a pointer; {known} are fields on the list too", places.len(), places.iter().map(|p| p.0).collect::<BTreeSet<_>>().len(), places.iter().filter(|p| !p.1.is_empty()).count());
    let mut agree = [0; 2]; for m in out.iter().filter(|m| m.way.is_empty() && m.same) { if let Some(f) = r.types[&m.ty].fields.iter().find(|f| !f.apart && u64::from(f.place) == m.at) { let plain = |s: &str| s.to_ascii_lowercase().replace(['_', ' '], ""); let (a, b) = (plain(&m.name), plain(&f.name)); agree[usize::from(!(a.ends_with(&b) || b.ends_with(a.trim_start_matches("get").trim_start_matches("is"))))] += 1 } }
    println!("where both name a member: {} say the same, {} differ", agree[0], agree[1]); out
}
