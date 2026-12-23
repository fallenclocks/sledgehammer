// Prototype: tables, constructors and destructors without RTTI.
// usage: nortti base <exe> <out.json>    what Sledgehammer does today (discover_static_vtables)
//        nortti events <exe> <out.jsonl> symbolic walk of every function, one JSON line per interesting one
use iced_x86::*;
use sledgehammer_scan::{pe::PeImage, rva::Rva};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&a[2]).unwrap();
    let img = PeImage::from_file_bytes(&data).unwrap();
    let t = std::time::Instant::now();
    if a[1] == "base" {
        let cg = sledgehammer_index::callgraph::CallGraph::build(&img);
        let fi = sledgehammer_index::cfg::FunctionIndex::from_image(&img);
        let s = sledgehammer_index::static_vtables::discover_static_vtables(&img, &cg, &fi, None);
        std::fs::write(&a[3], serde_json::to_vec(&s).unwrap()).unwrap();
        eprintln!("baseline: {} tables, {} folded, {:.1}s", s.vtables.len(), s.icf_shared_rvas.len(), t.elapsed().as_secs_f32());
    } else {
        events(&img, &data, &a[3]);
        eprintln!("events {:.1}s", t.elapsed().as_secs_f32());
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum V {
    U,
    Arg(u8, i32),
    Sp(i32),
    Ret(u32, i32),
    Img(u32),
    Imm(u64),
    Glob(u32, i32),      // value read from a global
    Fld(u8, i32, i32),   // value read from [arg n + off], then + off
}
impl V {
    fn add(self, d: i32) -> V {
        match self {
            V::Arg(n, o) => V::Arg(n, o.wrapping_add(d)),
            V::Sp(o) => V::Sp(o.wrapping_add(d)),
            V::Ret(s, o) => V::Ret(s, o.wrapping_add(d)),
            V::Img(r) => V::Img(r.wrapping_add_signed(d)),
            V::Imm(i) => V::Imm(i.wrapping_add_signed(d as i64)),
            V::Glob(g, o) => V::Glob(g, o.wrapping_add(d)),
            V::Fld(n, a, o) => V::Fld(n, a, o.wrapping_add(d)),
            V::U => V::U,
        }
    }
    fn js(self) -> String {
        match self {
            V::U => "0".into(),
            V::Arg(n, o) => format!("[\"a{n}\",{o}]"),
            V::Sp(o) => format!("[\"s\",{o}]"),
            V::Ret(s, o) => format!("[\"r{s}\",{o}]"),
            V::Img(r) => format!("[\"i\",{r}]"),
            V::Imm(i) => format!("[\"n\",{i}]"),
            V::Glob(g, o) => format!("[\"g{g}\",{o}]"),
            V::Fld(n, a, o) => format!("[\"f{n}_{a}\",{o}]"),
        }
    }
}
fn slot(r: Register) -> Option<usize> {
    let f = r.full_register();
    (f.is_gpr64()).then(|| f.number())
}
#[derive(Clone)]
struct St { r: [V; 16], x: [(V, V); 16], m: BTreeMap<i32, V> }
impl St {
    fn merge(&mut self, o: &St) {
        for i in 0..16 {
            if self.r[i] != o.r[i] { self.r[i] = V::U }
            if self.x[i].0 != o.x[i].0 { self.x[i].0 = V::U }
            if self.x[i].1 != o.x[i].1 { self.x[i].1 = V::U }
        }
        self.m.retain(|k, v| o.m.get(k) == Some(v));
    }
}

struct Ctx<'a> { img: &'a PeImage<'a>, base: u64, starts: Vec<u32>, ranges: HashMap<u32, Vec<(u32, u32)>>, iat: HashMap<u32, String> }
impl Ctx<'_> {
    fn code_ptr(&self, rva: u32) -> Option<u32> {
        let v = self.img.read_u64(Rva(rva))?.checked_sub(self.base)?;
        let v = u32::try_from(v).ok()?;
        self.img.is_code(u64::from(v)).then_some(v)
    }
    fn is_table(&self, rva: u32) -> bool {
        rva % 8 == 0 && !self.img.is_code(u64::from(rva)) && self.code_ptr(rva).is_some()
    }
}

struct Out { ev: Vec<String>, has_store: bool, ext: i32, test1: bool, calls0: Vec<u32>, ret: BTreeSet<String>, n: usize, leas: BTreeSet<u32>, data: BTreeSet<u32>, callees: BTreeSet<u32> }

fn events(img: &PeImage, data: &[u8], out: &str) {
    let base = img.preferred_image_base();
    // function starts: unwind data, direct call and jump targets, code pointers stored in data, code addresses taken
    let mut ranges: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
    let mut starts: BTreeSet<u32> = BTreeSet::new();
    let mut covered: Vec<(u32, u32)> = Vec::new();
    for i in 0..img.runtime_function_count() {
        if let Some(rf) = img.runtime_function(i) {
            let s = img.function_start(rf.begin).map_or(rf.begin, |r| r.0);
            ranges.entry(s).or_default().push((rf.begin, rf.end));
            starts.insert(s);
            covered.push((rf.begin, rf.end));
        }
    }
    covered.sort_unstable();
    let inside = |r: u32| { let i = covered.partition_point(|c| c.0 <= r); i > 0 && r < covered[i - 1].1 };
    let iat: HashMap<u32, String> = img.imports().map(|t| t.slots.into_iter().map(|s| (s.iat_rva, format!("{:?}", s))).collect()).unwrap_or_default();
    let mut leaf: BTreeSet<u32> = BTreeSet::new();
    for (sec, bytes) in img.data_sections() {
        for (i, w) in bytes.chunks_exact(8).enumerate() {
            let v = u64::from_le_bytes(w.try_into().unwrap());
            if let Some(t) = v.checked_sub(base) { if t < 1 << 32 && img.is_code(t) && !inside(t as u32) { leaf.insert(t as u32); } }
            let _ = (sec, i);
        }
    }
    for (sec, bytes) in img.code_sections() {
        let va = sec.virtual_address;
        for i in 0..bytes.len().saturating_sub(5) {
            if matches!(bytes[i], 0xE8 | 0xE9) {
                let d = i32::from_le_bytes(bytes[i + 1..i + 5].try_into().unwrap());
                let t = (va + i as u32 + 5).wrapping_add_signed(d);
                if t % 16 == 0 && img.is_code(u64::from(t)) && !inside(t) && inside(va + i as u32) { leaf.insert(t); }
            }
        }
        // what stands between functions, after padding
        let mut i = 0usize;
        while i < bytes.len() {
            let r = va + i as u32;
            if !inside(r) && (i == 0 || bytes[i - 1] == 0xCC || inside(r - 1)) && r % 16 == 0 && bytes[i] != 0xCC { leaf.insert(r); }
            i += 16 - (r % 16) as usize;
        }
    }
    let leaf: Vec<u32> = leaf.into_iter().collect();
    for (i, &l) in leaf.iter().enumerate() {
        let next = leaf.get(i + 1).copied().unwrap_or(l + 4096);
        let k = covered.partition_point(|c| c.0 <= l);
        let e = next.min(covered.get(k).map_or(l + 4096, |c| c.0)).min(l + 4096);
        ranges.insert(l, vec![(l, e)]);
        starts.insert(l);
    }
    let ctx = Ctx { img, base, starts: starts.iter().copied().collect(), ranges, iat };
    let _ = data;
    let n = ctx.starts.len();
    let parts: Vec<Vec<(u32, Out)>> = std::thread::scope(|sc| {
        let ctx = &ctx;
        (0..2).map(|k| sc.spawn(move || (k..n).step_by(2).map(|i| (ctx.starts[i], walk(ctx, ctx.starts[i]))).collect::<Vec<_>>())).collect::<Vec<_>>().into_iter().map(|h| h.join().unwrap()).collect()
    });
    let all: BTreeMap<u32, Out> = parts.into_iter().flatten().collect();
    if let Some(p) = std::env::args().nth(4) {
        let mut f = std::io::BufWriter::new(std::fs::File::create(p).unwrap());
        for (r, o) in &all { writeln!(f, "[{r},{:?},{:?}]", o.data.iter().collect::<Vec<_>>(), o.callees.iter().collect::<Vec<_>>()).unwrap(); }
    }
    // which functions matter: those that store a table, table slots, and whoever passes an object to one that stores
    let mut slots: HashSet<u32> = HashSet::new();
    for (sec, bytes) in img.data_sections() {
        for i in (0..bytes.len().saturating_sub(7)).step_by(8) {
            if let Some(t) = ctx.code_ptr(sec.virtual_address + i as u32) { slots.insert(t); }
        }
    }
    let storing: HashSet<u32> = all.iter().filter(|(_, o)| o.has_store).map(|(r, _)| *r).collect();
    let mut f = std::io::BufWriter::new(std::fs::File::create(out).unwrap());
    let mut kept = 0;
    for (r, o) in &all {
        let callers = o.calls0.iter().any(|c| storing.contains(c));
        if !(o.has_store || callers || (slots.contains(r) && o.test1)) { continue; }
        kept += 1;
        writeln!(f, "{{\"f\":{r},\"n\":{},\"ext\":{},\"t1\":{},\"slot\":{},\"ret\":[{}],\"ev\":[{}]}}", o.n, o.ext, o.test1 as u8, slots.contains(r) as u8,
            o.ret.iter().cloned().collect::<Vec<_>>().join(","), o.ev.join(",")).unwrap();
    }
    // every function: start, size, extent of its object
    let leas: BTreeSet<u32> = all.values().flat_map(|o| o.leas.iter().copied()).collect();
    writeln!(f, "{{\"starts\":{:?},\"leas\":{:?}}}", ctx.starts, leas.into_iter().collect::<Vec<_>>()).unwrap();
    eprintln!("{} functions ({} without unwind data), {} kept", all.len(), leaf.len(), kept);
}

fn walk(c: &Ctx, entry: u32) -> Out {
    let mut out = Out { ev: vec![], has_store: false, ext: 0, test1: false, calls0: vec![], ret: BTreeSet::new(), n: 0, leas: BTreeSet::new(), data: BTreeSet::new(), callees: BTreeSet::new() };
    let rs = &c.ranges[&entry];
    if rs.iter().map(|r| r.1 - r.0).sum::<u32>() > 256 * 1024 { return out; }
    let bytes: Vec<(u32, u32, &[u8])> = rs.iter().filter_map(|&(a, b)| Some((a, b, c.img.read(Rva(a), (b - a) as usize)?))).collect();
    let find = |r: u32| bytes.iter().find(|x| x.0 <= r && r < x.1);
    // decode by following the flow
    let mut ins: BTreeMap<u32, Instruction> = BTreeMap::new();
    let mut leaders: BTreeSet<u32> = BTreeSet::from([entry]);
    let mut todo = vec![entry];
    while let Some(mut at) = todo.pop() {
        while !ins.contains_key(&at) {
            let Some(&(a, _, b)) = find(at) else { break };
            let mut d = Decoder::with_ip(64, &b[(at - a) as usize..], u64::from(at), DecoderOptions::NONE);
            if !d.can_decode() { break; }
            let i = d.decode();
            if i.is_invalid() { break; }
            ins.insert(at, i);
            let next = i.next_ip() as u32;
            match i.flow_control() {
                FlowControl::ConditionalBranch => {
                    let t = i.near_branch_target() as u32;
                    if find(t).is_some() { leaders.insert(t); todo.push(t); }
                    leaders.insert(next);
                }
                FlowControl::UnconditionalBranch => {
                    let t = i.near_branch_target() as u32;
                    if i.op0_kind() == OpKind::NearBranch64 && find(t).is_some() && t != entry { leaders.insert(t); todo.push(t); }
                    break;
                }
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => break,
                _ => {}
            }
            at = next;
        }
    }
    // a jump through a table: what nobody else reaches inside the function is where it goes
    let mut cases: BTreeSet<u32> = BTreeSet::new();
    let by_table = ins.values().any(|i| i.flow_control() == FlowControl::IndirectBranch && i.op0_kind() == OpKind::Register);
    if by_table { for _ in 0..200 {
        let new: Vec<u32> = ins.values().filter(|i| matches!(i.flow_control(), FlowControl::UnconditionalBranch | FlowControl::Return | FlowControl::IndirectBranch))
            .map(|i| i.next_ip() as u32).filter(|n| !ins.contains_key(n) && find(*n).is_some_and(|x| x.2[(n - x.0) as usize] != 0xCC)).collect();
        if new.is_empty() { break; }
        for n in new {
            cases.insert(n); leaders.insert(n); let mut at = n;
            let mut go = vec![n];
            while let Some(k) = go.pop() { at = k; while !ins.contains_key(&at) {
                let Some(&(a, _, b)) = find(at) else { break };
                let mut d = Decoder::with_ip(64, &b[(at - a) as usize..], u64::from(at), DecoderOptions::NONE);
                if !d.can_decode() { break; }
                let i = d.decode(); if i.is_invalid() { break; }
                ins.insert(at, i); let next = i.next_ip() as u32;
                match i.flow_control() {
                    FlowControl::ConditionalBranch => { let t = i.near_branch_target() as u32; if find(t).is_some() { leaders.insert(t); go.push(t); } leaders.insert(next); }
                    FlowControl::UnconditionalBranch => { let t = i.near_branch_target() as u32; if i.op0_kind() == OpKind::NearBranch64 && find(t).is_some() && t != entry { leaders.insert(t); go.push(t); } break; }
                    FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => break,
                    _ => {}
                }
                at = next;
            } }
            let _ = at;
        }
    } }
    for i in ins.values() {
        if i.is_ip_rel_memory_operand() { let r = i.ip_rel_memory_address() as u32; if !c.img.is_code(u64::from(r)) { out.data.insert(r); } }
        if i.op0_kind() == OpKind::NearBranch64 { let t = i.near_branch_target() as u32; if !ins.contains_key(&t) { out.callees.insert(t); } }
    }
    out.n = ins.len();
    if out.n == 0 { return out; }
    // blocks
    let ls: Vec<u32> = leaders.iter().copied().filter(|l| ins.contains_key(l)).collect();
    let mut succ: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut body: HashMap<u32, Vec<Instruction>> = HashMap::new();
    for &l in &ls {
        let mut at = l; let mut v = vec![]; let mut s = vec![];
        while let Some(&i) = ins.get(&at) {
            v.push(i);
            let next = i.next_ip() as u32;
            match i.flow_control() {
                FlowControl::ConditionalBranch => { s.push(next); s.push(i.near_branch_target() as u32); break; }
                FlowControl::UnconditionalBranch => { if i.op0_kind() == OpKind::NearBranch64 { s.push(i.near_branch_target() as u32); } break; }
                FlowControl::IndirectBranch => { if i.op0_kind() == OpKind::Register { s.extend(cases.iter().copied()); } break; }
                FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                _ => {}
            }
            at = next;
            if leaders.contains(&at) { s.push(at); break; }
        }
        s.retain(|t| ins.contains_key(t) && leaders.contains(t));
        succ.insert(l, s); body.insert(l, v);
    }
    // reverse post order
    let mut order = vec![]; let mut seen = HashSet::new();
    let mut stack = vec![(entry, 0usize)]; seen.insert(entry);
    while let Some((b, k)) = stack.pop() {
        if let Some(&n) = succ[&b].get(k) { stack.push((b, k + 1)); if seen.insert(n) { stack.push((n, 0)); } } else { order.push(b); }
    }
    order.reverse();
    let mut inn: HashMap<u32, St> = HashMap::new();
    let mut st = St { r: [V::U; 16], x: [(V::U, V::U); 16], m: BTreeMap::new() };
    st.r[1] = V::Arg(0, 0); st.r[2] = V::Arg(1, 0); st.r[8] = V::Arg(2, 0); st.r[9] = V::Arg(3, 0); st.r[4] = V::Sp(0);
    inn.insert(entry, st);
    for b in order {
        let Some(mut s) = inn.remove(&b) else { continue };
        for i in &body[&b] { step(c, i, &mut s, &mut out, entry, &ins); }
        for t in &succ[&b] {
            match inn.get_mut(t) { Some(o) => o.merge(&s), None => { inn.insert(*t, s.clone()); } }
        }
    }
    out
}

fn addr(i: &Instruction, s: &St) -> V {
    if i.is_ip_rel_memory_operand() { return V::Img(i.ip_rel_memory_address() as u32); }
    if i.memory_index() != Register::None || i.segment_prefix() != Register::None { return V::U; }
    let d = i.memory_displacement64() as i64;
    match slot(i.memory_base()) { Some(b) => s.r[b].add(d as i32), None => V::U }
}

fn put(c: &Ctx, i: &Instruction, s: &mut St, o: &mut Out, a: V, v: V) {
    if let V::Sp(k) = a { s.m.insert(k, v); }
    if let V::Img(r) = v { if c.is_table(r) {
        o.has_store = true;
        o.ev.push(format!("[\"S\",{},{},{}]", i.ip(), a.js(), r));
    } }
}

fn step(c: &Ctx, i: &Instruction, s: &mut St, o: &mut Out, entry: u32, ins: &BTreeMap<u32, Instruction>) {
    use Mnemonic as M;
    // extent of the object in the first argument
    if i.op_count() > 0 && (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory) && i.mnemonic() != M::Lea {
        if let V::Arg(0, off) = addr(i, s) { let e = off + i.memory_size().size() as i32; if off >= 0 && off < 0x20000 && e > o.ext { o.ext = e; } }
    }
    let mem = |k: u32| i.op_kind(k) == OpKind::Memory;
    let reg = |k: u32| (i.op_kind(k) == OpKind::Register).then(|| i.op_register(k));
    match i.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => {
            let t = if i.op0_kind() == OpKind::NearBranch64 { i.near_branch_target().to_string() }
                else if i.is_ip_rel_memory_operand() && c.iat.contains_key(&(i.ip_rel_memory_address() as u32)) { format!("\"i{}\"", i.ip_rel_memory_address()) }
                else if mem(0) { if let V::U = addr(i, s) { "\"?\"".into() } else { format!("\"v{}\"", addr(i, s).js().replace('"', "'")) } }
                else { "\"?\"".into() };
            if i.op0_kind() == OpKind::NearBranch64 && s.r[1] != V::U { o.calls0.push(i.near_branch_target() as u32); }
            o.ev.push(format!("[\"C\",{},{},{},{},{},{}]", i.ip(), t, s.r[1].js(), s.r[2].js(), s.r[8].js(), s.r[9].js()));
            // the stack cookie check (cmp rcx,[cookie]; ...) keeps the return value
            let t = i.near_branch_target() as u32;
            let keeps = i.op0_kind() == OpKind::NearBranch64 && c.img.read(Rva(t), 3) == Some(&[0x48, 0x3B, 0x0D]);
            for k in [0usize, 1, 2, 8, 9, 10, 11] { if k != 0 || !keeps { s.r[k] = V::U } }
            for k in 0..6 { s.x[k] = (V::U, V::U) }
            if !keeps { s.r[0] = V::Ret(i.ip() as u32, 0); }
            return;
        }
        FlowControl::Return => { o.ret.insert(s.r[0].js()); return; }
        FlowControl::UnconditionalBranch => {
            let t = i.near_branch_target() as u32;
            if i.op0_kind() == OpKind::NearBranch64 && (!ins.contains_key(&t) || t == entry) {
                if s.r[1] != V::U { o.calls0.push(t); }
                o.ev.push(format!("[\"C\",{},{},{},{},{},{}]", i.ip(), t, s.r[1].js(), s.r[2].js(), s.r[8].js(), s.r[9].js()));
                o.ret.insert("\"tail\"".into());
            }
            return;
        }
        FlowControl::Next => {}
        _ => return,
    }
    match i.mnemonic() {
        M::Mov => {
            if mem(0) {
                let a = addr(i, s);
                let v = match reg(1) { Some(r) if r.is_gpr64() => s.r[slot(r).unwrap()], _ => V::U };
                put(c, i, s, o, a, v);
            } else if let Some(d) = reg(0).and_then(slot) {
                let v = if mem(1) {
                    if i.memory_size().size() == 8 { match addr(i, s) { V::Sp(k) => s.m.get(&k).copied().unwrap_or(V::U), V::Img(r) if !c.iat.contains_key(&r) => V::Glob(r, 0), V::Arg(n, k) => V::Fld(n, k, 0), _ => V::U } } else { V::U }
                } else if let Some(r) = reg(1).and_then(slot) { s.r[r] }
                else { V::Imm(i.immediate(1) & if reg(0).unwrap().is_gpr64() { u64::MAX } else { 0xffff_ffff }) };
                s.r[d] = if reg(0).unwrap().size() >= 4 { v } else { V::U };
            }
        }
        M::Lea => { if let V::Img(r) = addr(i, s) { if c.is_table(r) { o.leas.insert(r); } } if let Some(d) = reg(0).and_then(slot) { s.r[d] = addr(i, s); } }
        M::Push => { if let V::Sp(k) = s.r[4] { let v = reg(0).and_then(slot).map_or(V::U, |r| s.r[r]); s.r[4] = V::Sp(k - 8); s.m.insert(k - 8, v); } }
        M::Pop => { if let V::Sp(k) = s.r[4] { let v = s.m.get(&k).copied().unwrap_or(V::U); if let Some(d) = reg(0).and_then(slot) { s.r[d] = v; } s.r[4] = V::Sp(k + 8); } }
        M::Add | M::Sub if reg(0).is_some_and(|r| r.is_gpr64()) && !mem(1) && reg(1).is_none() => {
            let d = slot(reg(0).unwrap()).unwrap(); let k = i.immediate(1) as i64 as i32;
            s.r[d] = s.r[d].add(if i.mnemonic() == M::Add { k } else { k.wrapping_neg() });
        }
        M::Inc | M::Dec if reg(0).is_some() => { if let Some(d) = reg(0).and_then(slot) { s.r[d] = V::U; } }
        M::Xor if reg(0).is_some() && reg(0) == reg(1) => { if let Some(d) = reg(0).and_then(slot) { s.r[d] = V::Imm(0); } }
        M::Test | M::Cmp => {
            if i.mnemonic() == M::Test && reg(1).is_none() && !mem(0) && i.immediate(1) == 1 {
                if let Some(r) = reg(0).and_then(slot) { if s.r[r] == V::Arg(1, 0) { o.test1 = true; } }
            }
            if i.mnemonic() == M::Test && reg(1).is_none() && mem(0) && i.immediate(1) == 1 {
                if let V::Sp(k) = addr(i, s) { if s.m.get(&k) == Some(&V::Arg(1, 0)) || k == 16 { o.test1 = true; } }
            }
        }
        M::And if reg(0).is_some() && reg(1).is_none() && !mem(1) => {
            let d = reg(0).and_then(slot);
            if let Some(d) = d { if i.immediate(1) == 1 && s.r[d] == V::Arg(1, 0) { o.test1 = true; } s.r[d] = V::U; }
        }
        M::Movq | M::Vmovq => {
            if let (Some(d), Some(r)) = (reg(0).filter(|r| r.is_xmm()), reg(1).and_then(slot)) { s.x[d.number()] = (s.r[r], V::Imm(0)); }
            else if let (true, Some(x)) = (mem(0), reg(1).filter(|r| r.is_xmm())) { let a = addr(i, s); let v = s.x[x.number()].0; put(c, i, s, o, a, v); }
            else if let Some(d) = reg(0) { if d.is_xmm() { s.x[d.number()] = (V::U, V::U); } else if let Some(d) = slot(d) { s.r[d] = V::U; } }
        }
        M::Punpcklqdq | M::Vpunpcklqdq | M::Movlhps | M::Vmovlhps | M::Unpcklpd => {
            if let Some(d) = reg(0) { let (a, b) = if i.op_count() == 3 { (reg(1), reg(2)) } else { (reg(0), reg(1)) };
                s.x[d.number()] = match (a, b) { (Some(a), Some(b)) if a.is_xmm() && b.is_xmm() => (s.x[a.number()].0, s.x[b.number()].0), _ => (V::U, V::U) }; }
        }
        M::Movups | M::Movaps | M::Movdqa | M::Movdqu | M::Movupd | M::Movapd | M::Vmovups | M::Vmovaps | M::Vmovdqa | M::Vmovdqu | M::Vmovupd | M::Vmovapd => {
            if mem(0) { if let Some(x) = reg(1).filter(|r| r.is_xmm()) { let a = addr(i, s); let v = s.x[x.number()]; put(c, i, s, o, a, v.0); if a != V::U { put(c, i, s, o, a.add(8), v.1); } } }
            else if let Some(d) = reg(0).filter(|r| r.is_xmm()) {
                s.x[d.number()] = match reg(1) { Some(r) if r.is_xmm() => s.x[r.number()], _ => (V::U, V::U) };
            }
        }
        _ => {
            // anything else that writes: forget the target
            if mem(0) { if let V::Sp(k) = addr(i, s) { if !matches!(i.mnemonic(), M::Nop | M::Prefetchw) { s.m.remove(&k); } } }
            let mut fac = InstructionInfoFactory::new();
            let inf = fac.info(i);
            for u in inf.used_registers() {
                if matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite) {
                    let r = u.register();
                    if let Some(k) = slot(r) { if k != 4 { 
                        // a conditional move keeps the value when both sides agree
                        s.r[k] = V::U; } }
                    else if r.is_vector_register() { s.x[r.number() & 15] = (V::U, V::U); }
                }
            }
        }
    }
}
