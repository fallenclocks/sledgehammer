//! Stand-ins for files: what the run would write is caught here, with where it came from.
use super::label::L;
use super::taint::Taint;
use crate::cpu::{Cpu, R8, R9, RAX, RCX, RDX, RSP};
use crate::frozen::Space;

pub const HANDLE: u64 = 0x7E00_0000;
/// Label of byte `n` of file `i` is this + (i << 32) + n, when files are followed into memory.
pub const FROM_FILE: u64 = 0x3000_0000_0000;

#[derive(Default)]
pub struct File { pub path: String, pub write: bool, pub data: Vec<u8>, pub labels: Vec<L>, pub at: usize, pub opened: u64, pub stack: Vec<u64>, pub written: usize }

#[derive(Default)]
pub struct Os { pub files: Vec<File>, pub given: Vec<(String, Vec<u8>)>, pub calls: std::collections::BTreeMap<String, u32>, pub removed: Vec<String>, pub clock: u64, asked: u64, /** Instructions of earlier parts of this run. */ pub steps_before: u64, /** The game's own crash report has started. */ pub crashed: bool, folders: Vec<String>, pub follow_files: bool, /** Events of finished writes. */ pub finished: Vec<u64>, adopted: std::collections::BTreeMap<u64, usize>, places: std::collections::BTreeMap<u64, usize> }

fn text(s: &mut Space<'_>, a: u64, wide: bool) -> String {
    let mut o = String::new();
    for i in 0..1000 { let mut b = [0; 2]; if !s.read(a + i * if wide { 2 } else { 1 }, &mut b[..if wide { 2 } else { 1 }]) || b == [0; 2] { break } o.push(char::from_u32(u32::from(u16::from_le_bytes(b))).unwrap_or('?')) }
    o
}

pub fn known(name: &str) -> bool {
    matches!(name, "CreateFileW" | "CreateFileA" | "CreateFile2" | "WriteFile" | "ReadFile" | "CloseHandle" | "NtClose" | "FlushFileBuffers" | "SetEndOfFile" | "SetFilePointer" | "SetFilePointerEx" | "GetFileSize" | "GetFileSizeEx" | "GetFileType" | "GetFileInformationByHandle" | "GetFileInformationByHandleEx"
        | "GetFileAttributesW" | "GetFileAttributesA" | "GetFileAttributesExW" | "SetFileAttributesW" | "CreateDirectoryW" | "CreateDirectoryA" | "DeleteFileW" | "DeleteFileA" | "MoveFileExW" | "MoveFileW" | "MoveFileA" | "MoveFileExA" | "CopyFileW" | "RemoveDirectoryW" | "ReplaceFileW" | "FindFirstFileW" | "FindFirstFileExW" | "FindFirstFileA" | "FindClose" | "GetConsoleMode" | "WriteConsoleW" | "LockFile" | "UnlockFile" | "LockFileEx" | "UnlockFileEx"
        | "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" | "GetTickCount" | "GetTickCount64" | "SetFileTime" | "GetFileTime" | "NtCreateFile" | "NtOpenFile" | "NtWriteFile" | "NtReadFile" | "GetVolumeInformationW" | "GetDriveTypeW" | "CreateThread" | "GetLastError" | "SetLastError" | "MessageBoxA" | "MessageBoxW" | "GetFullPathNameW"
        | "VirtualAlloc" | "VirtualAllocEx" | "VirtualAllocExNuma" | "VirtualAlloc2" | "VirtualQuery" | "QueryPerformanceCounter" | "RtlQueryPerformanceCounter" | "PeekMessageW" | "PeekMessageA" | "GetMessageW" | "GetMessageA" | "_aligned_malloc" | "MsgWaitForMultipleObjectsEx" | "MsgWaitForMultipleObjects" | "MiniDumpWriteDump" )
}

impl Os {
    fn path(&mut self, s: &mut Space<'_>, a: u64, wide: bool) -> String { text(s, a, wide) }
    fn adopt(&mut self, h: u64, step: u64, stack: &dyn Fn() -> Vec<u64>) { self.files.push(File { path: format!("already-open-{h:x}"), write: true, data: vec![], labels: vec![], at: self.places.get(&h).copied().unwrap_or(0), opened: step, stack: stack(), written: 0 }); self.adopted.insert(h, self.files.len() - 1); }
    fn file(&mut self, h: u64) -> Option<&mut File> { if let Some(i) = self.adopted.get(&h) { return self.files.get_mut(*i) } h.checked_sub(HANDLE).filter(|i| i % 4 == 0).and_then(|i| self.files.get_mut(i as usize / 4)) }
    fn error(s: &mut Space<'_>, code: u32) { let t = s.gs; s.write(t + 0x68, &code.to_le_bytes()); }

    /// Answers `name` from the registers. `None` when the call has to be run as it is.
    pub fn call<'w>(&mut self, name: &str, c: &mut Cpu, s: &mut Space<'w>, t: &mut Option<Taint<'w>>, step: u64, stack: &dyn Fn() -> Vec<u64>) -> Option<()> {
        *self.calls.entry(name.to_owned()).or_default() += 1;
        let (a, b, d, e) = (c.gpr[RCX], c.gpr[RDX], c.gpr[R8], c.gpr[R9]);
        let arg = |s: &mut Space<'_>, i: u64| { let mut v = [0; 8]; s.read(c.gpr[RSP] + i * 8, &mut v); u64::from_le_bytes(v) };
        const BAD: u64 = u64::MAX;
        let r = match name {
            "VirtualAlloc" | "VirtualAllocEx" | "VirtualAllocExNuma" | "VirtualAlloc2" => {
                let (at, len) = if name == "VirtualAlloc" { (a, b) } else { (b, d) };
                if at == 0 { let r = s.allocate_at(len.next_multiple_of(0x1000), 0x1_0000); if r == 0 { self.removed.push(format!("{name} of {len:x} bytes failed")) } r } else { s.map(at & !0xFFF, len + (at & 0xFFF)); at & !0xFFF }
            }
            "QueryPerformanceCounter" | "RtlQueryPerformanceCounter" => {
                // the time since the start of Windows that the system left in its shared page, and 300 instructions for each tenth of a microsecond
                let since = { let mut v = [0; 8]; if s.read(0x7FFE_0008, &mut v) && v != [0; 8] { u64::from_le_bytes(v) } else { 1 << 40 } };
                self.asked += 1; s.write(a, &(since + (self.steps_before + step) / 300 + self.asked).to_le_bytes()); 1
            }
            "_aligned_malloc" => s.allocate_at(a, b.max(32).next_power_of_two()),
            "VirtualQuery" => {
                let at = a & !0xFFF; let mut v = [0u8; 48]; let all = s.world().source().regions(); let i = all.partition_point(|r| r.start <= at);
                let (start, len, state, protect, kind) = match i.checked_sub(1).map(|i| all[i]).filter(|r| at < r.start + r.len) {
                    Some(r) => (r.start, r.start + r.len - at, 0x1000u32, match (r.writable, r.executable) { (true, false) => 4u32, (false, false) => 2, (false, true) => 0x20, _ => 0x40 }, if r.private { 0x2_0000u32 } else { 0x100_0000 }),
                    None if s.is_scratch(at) => (at, 0x1_0000, 0x1000, 4, 0x2_0000),
                    None => (0, all.get(i).map_or(0x1000, |r| r.start - at), 0x1_0000, 1, 0),
                };
                v[..8].copy_from_slice(&at.to_le_bytes()); v[8..16].copy_from_slice(&start.to_le_bytes()); v[16..20].copy_from_slice(&protect.to_le_bytes()); v[24..32].copy_from_slice(&len.to_le_bytes());
                v[32..36].copy_from_slice(&state.to_le_bytes()); v[36..40].copy_from_slice(&protect.to_le_bytes()); v[40..44].copy_from_slice(&kind.to_le_bytes());
                if s.write(b, &v) { 48 } else { 0 }
            }
            "PeekMessageW" | "PeekMessageA" | "GetMessageW" | "GetMessageA" => 0,
            "MsgWaitForMultipleObjectsEx" | "MsgWaitForMultipleObjects" => 0x102,
            "MiniDumpWriteDump" => { self.crashed = true; 0 }
            "CreateFileW" | "CreateFileA" | "CreateFile2" => {
                let how = if name == "CreateFile2" { e as u32 } else { arg(s, 5) as u32 };
                let path = self.path(s, a, name != "CreateFileA"); let write = b & 0x4000_0000 != 0 || b & 6 != 0 || b & 0x1000_0000 != 0;
                if write && path.to_lowercase().contains("crash") { self.crashed = true }
                let given = self.given.iter().find(|g| path.replace('\\', "/").to_lowercase().ends_with(&g.0.to_lowercase())).map(|g| g.1.clone());
                let own = self.files.iter().rev().find(|f| f.write && f.path == path).map(|f| (f.data.clone(), f.labels.clone()));
                let (data, labels) = if how == 2 || how == 1 && write || how == 5 { (vec![], vec![]) } else if let Some(o) = own { o } else if let Some(g) = given { let n = g.len(); (g, vec![0; n]) } else if write { (vec![], vec![]) } else { Self::error(s, 2); c.gpr[RAX] = BAD; return Some(()) };
                Self::error(s, 0);
                self.files.push(File { path, write, data, labels, at: 0, opened: step, stack: stack(), written: 0 });
                HANDLE + (self.files.len() as u64 - 1) * 4
            }
            "WriteFile" => {
                let mut v = vec![0; d.min(1 << 24) as usize]; if !s.read(b, &mut v) { c.gpr[RAX] = 0; return Some(()) }
                let ls: Vec<L> = match t { Some(t) => (0..v.len() as u64).map(|i| t.get(b + i, s)).collect(), None => vec![0; v.len()] };
                if e != 0 { s.write(e, &(v.len() as u32).to_le_bytes()); }
                // a file the game had open before: its name is not known here
                if self.file(a).is_none() && a < HANDLE { self.adopt(a, step, stack) }
                // a write with a place of its own, which is finished at once
                let over = arg(s, 5); let mut o = [0; 32];
                if over > 0x1_0000 && s.read(over, &mut o) { let n = |i: usize| u64::from_le_bytes(o[i..i + 8].try_into().unwrap()); s.write(over, &0u64.to_le_bytes()); s.write(over + 8, &(v.len() as u64).to_le_bytes()); self.finished.push(n(24) & !1); if let Some(f) = self.file(a) { f.at = n(16) as usize } }
                if let Some(f) = self.file(a) { let end = f.at + v.len(); if f.data.len() < end { f.data.resize(end, 0); f.labels.resize(end, 0) } f.data[f.at..end].copy_from_slice(&v); f.labels[f.at..end].copy_from_slice(&ls); f.at = end; f.written += v.len(); }
                1
            }
            "ReadFile" => {
                let Some(f) = self.file(a) else { if e != 0 { s.write(e, &[0; 4]); } c.gpr[RAX] = 0; return Some(()) };
                let n = (d as usize).min(f.data.len().saturating_sub(f.at)); let v = f.data[f.at..f.at + n].to_vec(); f.at += n;
                s.write(b, &v); if let Some(t) = t { if self.follow_files { let i = (a - HANDLE) / 4; let from = self.files[i as usize].at - n; for k in 0..n as u64 { t.set(b + k, FROM_FILE + (i << 32) + from as u64 + k, s) } } else { t.fill(b, n as u64, 0, s) } } if e != 0 { s.write(e, &(n as u32).to_le_bytes()); } 1
            }
            "CloseHandle" | "NtClose" => if self.file(a).is_some() { u64::from(name == "CloseHandle") } else { u64::from(name == "CloseHandle") },
            "GetFileType" => u64::from(self.file(a).is_some() || self.places.contains_key(&a) || a > 0x100),
            "SetFilePointer" | "SetFilePointerEx" => {
                let ex = name == "SetFilePointerEx"; let how = e as u32;
                let Some(f) = self.file(a) else {
                    // not written to yet: remember where it stands
                    let by = if ex { b as i64 } else { i64::from(b as i32) }; let at = if how == 0 { by.max(0) as usize } else { (self.places.get(&a).copied().unwrap_or(0) as i64 + if how == 1 { by } else { 0 }).max(0) as usize };
                    self.places.insert(a, at); if ex { if d != 0 { s.write(d, &(at as u64).to_le_bytes()); } } else if d != 0 { s.write(d, &((at >> 32) as u32).to_le_bytes()); }
                    c.gpr[RAX] = if ex { 1 } else { at as u64 & 0xFFFF_FFFF }; return Some(()) };
                let by = if ex { b as i64 } else { i64::from(b as i32) };
                let at = (match how { 0 => 0, 1 => f.at as i64, _ => f.data.len() as i64 } + by).max(0); f.at = at as usize;
                if ex { if d != 0 { s.write(d, &at.to_le_bytes()); } 1 } else { if d != 0 { s.write(d, &((at >> 32) as u32).to_le_bytes()); } at as u64 & 0xFFFF_FFFF }
            }
            "SetEndOfFile" => { if let Some(f) = self.file(a) { let n = f.at; f.data.resize(n, 0); f.labels.resize(n, 0) } 1 }
            "GetFileSize" => { let n = self.file(a).map_or(0xFFFF_FFFF, |f| f.data.len() as u64); if b != 0 { s.write(b, &[0; 4]); } n }
            "GetFileSizeEx" => { let n = self.file(a).map(|f| f.data.len() as u64); s.write(b, &n.unwrap_or(0).to_le_bytes()); u64::from(n.is_some()) }
            "GetFileInformationByHandle" => { let n = self.file(a).map_or(0, |f| f.data.len() as u32); let mut v = [0; 52]; v[0] = 0x80; v[36..40].copy_from_slice(&n.to_le_bytes()); v[40] = 1; s.write(b, &v); 1 }
            "GetFileInformationByHandleEx" | "GetVolumeInformationW" | "GetConsoleMode" => 0,
            "GetFileAttributesW" | "GetFileAttributesA" => {
                let p = self.path(s, a, name.ends_with('W')); let q = p.replace('\\', "/").to_lowercase();
                let is_file = self.files.iter().any(|f| f.write && f.path == p) || self.given.iter().any(|g| q.ends_with(&g.0.to_lowercase()));
                // a name with a dot at its end part is a file that is not there; any other is a folder that is
                if is_file { 0x80 } else if q.rsplit('/').next().is_some_and(|n| n.contains('.')) { Self::error(s, 2); 0xFFFF_FFFF } else { 0x10 }
            }
            "GetFileAttributesExW" => { let p = self.path(s, a, true); let q = p.replace('\\', "/").to_lowercase(); let n = self.files.iter().rev().find(|f| f.write && f.path == p).map(|f| f.data.len()).or_else(|| self.given.iter().find(|g| q.ends_with(&g.0.to_lowercase())).map(|g| g.1.len()));
                let folder = n.is_none() && !q.rsplit('/').next().is_some_and(|n| n.contains('.')); if n.is_none() && !folder { Self::error(s, 2); c.gpr[RAX] = 0; return Some(()) } let mut v = [0; 36]; v[0] = if folder { 0x10 } else { 0x80 }; v[32..36].copy_from_slice(&(n.unwrap_or(0) as u32).to_le_bytes()); s.write(d, &v); 1 }
            "CreateDirectoryW" | "CreateDirectoryA" => { let p = self.path(s, a, name.ends_with('W')); if self.folders.contains(&p) { Self::error(s, 183); 0 } else { self.folders.push(p); 1 } }
            "DeleteFileW" | "DeleteFileA" | "MoveFileExW" | "MoveFileW" | "MoveFileA" | "MoveFileExA" | "CopyFileW" | "RemoveDirectoryW" | "ReplaceFileW" => { let w = !name.ends_with('A'); let p = self.path(s, a, w); self.removed.push(format!("{name} {p}")); if name.starts_with("Move") { let q = self.path(s, b, w); if let Some(f) = self.files.iter_mut().rev().find(|f| f.path == p) { f.path = q } } 1 }
            "FindFirstFileW" | "FindFirstFileExW" | "FindFirstFileA" => { Self::error(s, 2); BAD }
            "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => { self.clock += 10_000; s.write(a, &(0x1DB_0000_0000_0000u64 + self.clock).to_le_bytes()); 0 }
            "GetTickCount" | "GetTickCount64" => { self.clock += 10_000; (1 << 28) + self.clock / 10_000 }
            "NtWriteFile" => {
                let (status, from, n, place) = (arg(s, 5), arg(s, 6), arg(s, 7) as u32 as u64, arg(s, 8));
                let mut v = vec![0; n.min(1 << 24) as usize]; if !s.read(from, &mut v) { c.gpr[RAX] = 0xC000_0005; return Some(()) }
                let ls: Vec<L> = match t { Some(t) => (0..n).map(|i| t.get(from + i, s)).collect(), None => vec![0; v.len()] };
                if self.file(a).is_none() && a < HANDLE { self.adopt(a, step, stack) }
                let mut p = [0; 8]; let at = (place != 0 && s.read(place, &mut p)).then(|| i64::from_le_bytes(p)).filter(|p| *p >= 0);
                if let Some(f) = self.file(a) { if let Some(p) = at { f.at = p as usize } let end = f.at + v.len(); if f.data.len() < end { f.data.resize(end, 0); f.labels.resize(end, 0) } f.data[f.at..end].copy_from_slice(&v); f.labels[f.at..end].copy_from_slice(&ls); f.at = end; f.written += v.len(); }
                if status != 0 { s.write(status, &0u64.to_le_bytes()); s.write(status + 8, &n.to_le_bytes()); }
                self.finished.push(b & !1); 0
            }
            "NtCreateFile" | "NtOpenFile" | "NtReadFile" => 0xC000_0001,
            "WriteConsoleW" | "FlushFileBuffers" | "SetFileAttributesW" | "FindClose" | "LockFile" | "UnlockFile" | "LockFileEx" | "UnlockFileEx" | "SetFileTime" | "GetFileTime" => 1,
            "MessageBoxA" | "MessageBoxW" => { let p = self.path(s, b, name.ends_with('W')); self.removed.push(format!("{name} {p}")); 1 }
            "CreateThread" => 0,
            _ => return None,
        };
        c.gpr[RAX] = r;
        Some(())
    }
}
