//! Walks a stopped thread's stack with the unwind data of the modules it runs in.

/// A loaded module and its function table.
pub struct Module { pub base: u64, pub size: u64, pub name: String, table: Vec<[u32; 3]> }

/// One frame: where it stands, the start of that function, and the stack pointer there.
#[derive(Clone, Debug)]
pub struct Frame { pub module: usize, pub at: u64, pub function: u64, pub rsp: u64, pub gpr: [u64; 16] }

pub const NO_MODULE: usize = usize::MAX;
type Read<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

fn word<const N: usize>(read: Read<'_>, at: u64) -> Option<[u8; N]> { let mut b = [0; N]; read(at, &mut b).then_some(b) }
fn u32_at(read: Read<'_>, at: u64) -> Option<u32> { word(read, at).map(u32::from_le_bytes) }
fn u64_at(read: Read<'_>, at: u64) -> Option<u64> { word(read, at).map(u64::from_le_bytes) }

impl Module {
    pub fn load(base: u64, name: &str, read: Read<'_>) -> Option<Self> {
        let header = base + u64::from(u32_at(read, base + 0x3C)?);
        let size = u64::from(u32_at(read, header + 24 + 56)?);
        let (at, len) = (u32_at(read, header + 24 + 112 + 3 * 8)?, u32_at(read, header + 24 + 112 + 3 * 8 + 4)?);
        let mut bytes = vec![0; len as usize];
        if at == 0 || !read(base + u64::from(at), &mut bytes) { bytes.clear() }
        let table = bytes.chunks_exact(12).map(|c| [0, 4, 8].map(|i| u32::from_le_bytes(c[i..i + 4].try_into().unwrap()))).collect();
        Some(Self { base, size, name: name.to_lowercase(), table })
    }
    fn entry(&self, rva: u32) -> Option<[u32; 3]> {
        let i = self.table.partition_point(|f| f[0] <= rva).checked_sub(1)?;
        (rva < self.table[i][1]).then_some(self.table[i])
    }
}

pub fn module_of(modules: &[Module], at: u64) -> usize {
    modules.iter().position(|m| at.wrapping_sub(m.base) < m.size).unwrap_or(NO_MODULE)
}

/// `name+offset` of an address; the program itself is `exe`.
pub fn place(modules: &[Module], at: u64) -> String {
    match module_of(modules, at) { NO_MODULE => "?".into(), 0 => format!("exe+{:x}", at - modules[0].base), i => format!("{}+{:x}", modules[i].name, at - modules[i].base) }
}

/// The frames of a thread that stands at `rip`, innermost first.
pub fn walk(modules: &[Module], read: Read<'_>, mut gpr: [u64; 16], mut rip: u64, max: usize) -> Vec<Frame> {
    let mut out = vec![];
    while out.len() < max && rip != 0 {
        let module = module_of(modules, rip);
        // a return address may lie behind the function's last instruction
        let look = if out.is_empty() { rip } else { rip - 1 };
        let mut frame = Frame { module, at: rip, function: 0, rsp: gpr[4], gpr };
        if module == NO_MODULE { out.push(frame); break }
        let m = &modules[module];
        let entry = m.entry((look - m.base) as u32);
        let Some(mut entry) = entry else {
            // no unwind data: a function that never moves the stack pointer
            out.push(frame);
            let Some(back) = u64_at(read, gpr[4]) else { break };
            rip = back; gpr[4] += 8; continue;
        };
        let mut offset = (rip - m.base) as u32 - entry[0]; let mut first = true; let mut ok = true;
        for _ in 0..32 {
            let info = m.base + u64::from(entry[2]);
            let Some(h) = word::<4>(read, info) else { ok = false; break };
            let (flags, count) = (h[0] >> 3, usize::from(h[2])); let (reg, up) = (usize::from(h[3] & 15), u64::from(h[3] >> 4) * 16);
            let mut codes = vec![0; count * 2]; if !read(info + 4, &mut codes) { ok = false; break }
            let code = |i: usize| u16::from_le_bytes([codes[i * 2], codes[i * 2 + 1]]);
            let big = |i: usize| u64::from(code(i)) | u64::from(code(i + 1)) << 16;
            // once a frame register is set, what was saved is found from it
            let mut from = gpr[4]; let mut i = 0;
            while i < count { let (op, n) = (codes[i * 2 + 1] & 15, codes[i * 2 + 1] >> 4); if op == 3 && (!first || u32::from(codes[i * 2]) <= offset) { from = gpr[reg].wrapping_sub(up) } i += match op { 1 => if n == 0 { 2 } else { 3 }, 4 | 8 | 6 => 2, 5 | 9 | 7 => 3, _ => 1 } }
            let mut i = 0;
            while i < count {
                let (when, op, n) = (u32::from(codes[i * 2]), codes[i * 2 + 1] & 15, u64::from(codes[i * 2 + 1] >> 4));
                let slots = match op { 0 | 2 | 3 | 10 => 1, 1 => if n == 0 { 2 } else { 3 }, 4 | 8 | 6 => 2, 5 | 9 | 7 => 3, _ => 1 };
                if i + slots > count { break }
                if !first || when <= offset {
                    match op {
                        0 => { let Some(v) = u64_at(read, gpr[4]) else { ok = false; break }; gpr[4] += 8; if n != 4 { gpr[n as usize] = v } }
                        1 => gpr[4] += if n == 0 { u64::from(code(i + 1)) * 8 } else { big(i + 1) },
                        2 => gpr[4] += n * 8 + 8,
                        3 => gpr[4] = gpr[reg].wrapping_sub(up),
                        4 | 5 => { let at = from + if op == 4 { u64::from(code(i + 1)) * 8 } else { big(i + 1) }; if let Some(v) = u64_at(read, at) { gpr[n as usize] = v } }
                        10 => { let at = gpr[4] + n * 8; let (Some(r), Some(s)) = (u64_at(read, at), u64_at(read, at + 24)) else { ok = false; break }; rip = r; gpr[4] = s; }
                        _ => {}
                    }
                }
                i += slots;
            }
            if !ok || flags & 4 == 0 { break }
            let at = info + 4 + ((count + 1) & !1) as u64 * 2;
            let Some(p) = word::<12>(read, at) else { ok = false; break };
            entry = [0, 4, 8].map(|i| u32::from_le_bytes(p[i..i + 4].try_into().unwrap())); first = false; offset = u32::MAX;
        }
        frame.function = m.base + u64::from(entry[0]);
        let stood = frame.rsp; out.push(frame);
        if !ok || gpr[4] < stood { break }
        let Some(back) = u64_at(read, gpr[4]) else { break };
        rip = back; gpr[4] += 8;
    }
    out
}
