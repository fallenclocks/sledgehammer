//! Files for the runs in a frozen copy.
//!
//! A function that reads a file gets the real one from the disk. What it writes stays in the
//! run: no file on the disk is ever made, changed or removed. For each file the run also keeps
//! which functions were at work when it was opened, read, written and closed. The innermost
//! one that was at work every time is the one that saves, or loads.

use std::collections::BTreeMap;

use crate::cpu::{Cpu, R8, R9, RAX, RCX, RDX, RSP};

use super::space::Space;

/// Where the runs get files from. Only reads.
pub trait Disk: Sync {
    /// All bytes of the file.
    fn read(&self, path: &str) -> Option<Vec<u8>>;
    /// Whether it is a folder, and how many bytes the file has.
    fn look(&self, path: &str) -> Option<(bool, u64)>;
    /// What a folder holds, each with what [`Disk::look`] says of it.
    fn list(&self, folder: &str) -> Vec<(String, bool, u64)>;
}

/// A system function that is about files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Open {
        wide: bool,
    },
    Open2,
    Read,
    Write,
    Close,
    Seek,
    SeekEx,
    Size,
    SizeEx,
    Type,
    Info,
    InfoEx,
    Attributes {
        wide: bool,
    },
    AttributesEx {
        wide: bool,
    },
    Move {
        wide: bool,
    },
    Replace,
    Copy {
        wide: bool,
    },
    Delete {
        wide: bool,
    },
    FindFirst {
        wide: bool,
    },
    FindNext {
        wide: bool,
    },
    FindClose,
    Waited,
    /// Works, and nothing comes of it.
    Fine,
}

pub(super) fn by_name(name: &str) -> Option<Call> {
    let wide = name.ends_with('W');
    Some(match name {
        "CreateFileW" | "CreateFileA" => Call::Open { wide },
        "CreateFile2" => Call::Open2,
        "ReadFile" => Call::Read,
        "WriteFile" => Call::Write,
        "CloseHandle" => Call::Close,
        "SetFilePointer" => Call::Seek,
        "SetFilePointerEx" => Call::SeekEx,
        "GetFileSize" => Call::Size,
        "GetFileSizeEx" => Call::SizeEx,
        "GetFileType" => Call::Type,
        "GetFileInformationByHandle" => Call::Info,
        "GetFileInformationByHandleEx" => Call::InfoEx,
        "GetFileAttributesW" | "GetFileAttributesA" => Call::Attributes { wide },
        "GetFileAttributesExW" | "GetFileAttributesExA" => Call::AttributesEx { wide },
        "MoveFileW"
        | "MoveFileA"
        | "MoveFileExW"
        | "MoveFileExA"
        | "MoveFileWithProgressW"
        | "MoveFileWithProgressA" => Call::Move { wide },
        "ReplaceFileW" => Call::Replace,
        "CopyFileW" | "CopyFileA" | "CopyFileExW" | "CopyFileExA" => Call::Copy { wide },
        "DeleteFileW" | "DeleteFileA" => Call::Delete { wide },
        "FindFirstFileW" | "FindFirstFileA" | "FindFirstFileExW" | "FindFirstFileExA" => {
            Call::FindFirst { wide }
        }
        "FindNextFileW" | "FindNextFileA" => Call::FindNext { wide },
        "FindClose" => Call::FindClose,
        "GetOverlappedResult" | "GetOverlappedResultEx" => Call::Waited,
        "FlushFileBuffers"
        | "SetEndOfFile"
        | "SetFileTime"
        | "SetFileAttributesW"
        | "SetFileAttributesA"
        | "CreateDirectoryW"
        | "CreateDirectoryA"
        | "CreateDirectoryExW"
        | "RemoveDirectoryW"
        | "RemoveDirectoryA"
        | "LockFile"
        | "LockFileEx"
        | "UnlockFile"
        | "UnlockFileEx"
        | "SetFileInformationByHandle"
        | "SetFileValidData" => Call::Fine,
        _ => return None,
    })
}

/// A function of the game that is at work, and where its stack begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    function: u64,
    stack: u64,
}

/// What a run did with one file.
#[derive(Debug, Clone, Default)]
pub struct FileUse {
    /// Its path, as the game gave it or, when that was not a full one, from the game's folder.
    /// A file that was renamed has its last name.
    pub path: String,
    /// It was opened to be written.
    pub written: bool,
    /// What it held at the end. For a file that is only read, what it holds on the disk.
    pub bytes: Vec<u8>,
    /// Bytes that were read, those that were read twice counted twice.
    pub read: u64,
    /// Bytes that were written.
    pub wrote: u64,
    /// It was closed.
    pub closed: bool,
    /// The function that opened it first.
    pub opened_by: u64,
    /// The functions that were at work each time something was done with it, outermost first.
    pub during: Vec<u64>,
    hull: Option<Vec<Frame>>,
}

impl FileUse {
    fn done_by(&mut self, frames: &[Frame]) {
        match &mut self.hull {
            None => self.hull = Some(frames.to_vec()),
            Some(hull) => {
                let same = hull.iter().zip(frames).take_while(|(a, b)| a == b).count();
                hull.truncate(same);
            }
        }
        self.during = self.hull.iter().flatten().map(|f| f.function).collect();
    }
}

struct Handle {
    file: usize,
    at: u64,
    append: bool,
}

/// How a cell holds a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Held {
    /// A whole number of this many bytes.
    Whole(u8),
    /// A decimal number of this many bytes.
    Decimal(u8),
}

impl Held {
    /// The bits that hold `value`.
    #[must_use]
    pub fn bits(self, value: f64) -> u64 {
        match self {
            Self::Decimal(4) => u64::from((value as f32).to_bits()),
            Self::Decimal(_) => value.to_bits(),
            Self::Whole(_) => value as i64 as u64,
        }
    }

    /// Bytes of the cell.
    #[must_use]
    pub const fn size(self) -> u8 {
        match self {
            Self::Whole(n) | Self::Decimal(n) => n,
        }
    }
}

/// A number that is looked for in everything a run reads or writes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sought {
    /// Which number, for whoever asked.
    pub number: usize,
    /// What the game holds for it.
    pub value: f64,
}

/// A cell that held a number when a run used it.
#[derive(Debug, Clone)]
pub(super) struct Met {
    pub(super) number: usize,
    pub(super) at: u64,
    pub(super) held: Held,
    /// What it was looked for with.
    pub(super) value: f64,
    frames: Vec<Frame>,
}

impl Met {
    pub(super) fn cell(&self) -> super::saves::Cell {
        super::saves::Cell {
            number: self.number,
            at: self.at,
            held: self.held,
        }
    }
}

/// Cells kept for one run.
const MOST_MET: usize = 256;
/// Largest file that is read from the disk.
const LARGEST: u64 = 256 << 20;
/// Bytes that one run may write to files.
const MOST_WRITTEN: usize = 64 << 20;
/// Files that one run may open.
const MOST_FILES: usize = 512;
/// The first number that stands for an open file. The system's own are small.
const FIRST_HANDLE: u64 = 0x5F1E_0000;
const FIRST_SEARCH: u64 = 0x5F2E_0000;
const NO_HANDLE: u64 = u64::MAX;

/// The files of one run at a time.
pub(super) struct Files<'w> {
    disk: &'w dyn Disk,
    pub(super) uses: Vec<FileUse>,
    handles: BTreeMap<u64, Handle>,
    searches: Vec<Vec<(String, bool, u64)>>,
    frames: Vec<Frame>,
    sought: Vec<Sought>,
    /// Look at what is written, and not at what is read.
    in_writes: bool,
    pub(super) met: Vec<Met>,
    pub(super) missed: Vec<(String, u64)>,
    /// Files that are there instead of those on the disk.
    pub(super) instead: Vec<(String, Vec<u8>)>,
    /// What was read before, since many runs ask for the same few files.
    kept: BTreeMap<String, Option<Vec<u8>>>,
    folder: Option<String>,
}

impl<'w> Files<'w> {
    pub(super) fn new(disk: &'w dyn Disk) -> Self {
        Self {
            disk,
            uses: Vec::new(),
            handles: BTreeMap::new(),
            searches: Vec::new(),
            frames: Vec::new(),
            sought: Vec::new(),
            in_writes: false,
            met: Vec::new(),
            missed: Vec::new(),
            instead: Vec::new(),
            kept: BTreeMap::new(),
            folder: None,
        }
    }

    pub(super) fn reset(&mut self) {
        self.uses.clear();
        self.handles.clear();
        self.searches.clear();
        self.frames.clear();
        self.met.clear();
        self.missed.clear();
    }

    /// From now on, notes who reads these numbers from the game's memory, or writes them.
    pub(super) fn seek(&mut self, sought: &[Sought], in_writes: bool) {
        self.sought = sought.to_vec();
        self.in_writes = in_writes;
    }

    /// A call of the game's code begins.
    pub(super) fn enter(&mut self, function: u64, stack: u64) {
        self.leave(stack);
        self.frames.push(Frame { function, stack });
    }

    fn leave(&mut self, stack: u64) {
        while self.frames.last().is_some_and(|f| f.stack <= stack) {
            self.frames.pop();
        }
    }

    /// Instructions that the run gets on top. Who writes a file is worth waiting for.
    pub(super) fn more_time(&self) -> u64 {
        const WRITING: u64 = 20_000_000;
        const READING: u64 = 2_000_000;
        if self.uses.iter().any(|f| f.written) {
            WRITING
        } else if self.uses.is_empty() {
            0
        } else {
            READING
        }
    }

    /// Whether numbers are looked for in what is read, or in what is written.
    pub(super) fn seeks(&self, in_writes: bool) -> bool {
        !self.sought.is_empty() && self.in_writes == in_writes
    }

    /// `size` bytes that hold `bits` were read or written at `at`.
    pub(super) fn meet(&mut self, at: u64, size: usize, bits: u64) {
        if self.met.len() >= MOST_MET || bits == 0 {
            return;
        }
        for sought in &self.sought {
            let x = sought.value;
            let whole = x.fract() == 0.0;
            let held = match size {
                2 if whole && f64::from(bits as i16) == x => Held::Whole(2),
                4 if whole && f64::from(bits as i32) == x => Held::Whole(4),
                4 if f32::from_bits(bits as u32) == x as f32 => Held::Decimal(4),
                8 if whole && bits as i64 as f64 == x => Held::Whole(8),
                8 if f64::from_bits(bits) == x => Held::Decimal(8),
                _ => continue,
            };
            if !self
                .met
                .iter()
                .any(|m| m.at == at && m.number == sought.number)
            {
                self.met.push(Met {
                    number: sought.number,
                    at,
                    held,
                    value: x,
                    frames: self.frames.clone(),
                });
            }
        }
    }

    /// The same for a block that was copied.
    pub(super) fn meet_block(&mut self, at: u64, block: &[u8]) {
        const LONGEST: usize = 1 << 14;
        for (i, four) in block.as_chunks::<4>().0.iter().enumerate() {
            if i * 4 >= LONGEST {
                break;
            }
            self.meet(at + i as u64 * 4, 4, u64::from(u32::from_le_bytes(*four)));
        }
    }

    /// The innermost function that was at work for everything that was done with file `n`, and
    /// when each of these cells was met.
    pub(super) fn whole(&self, n: usize, cells: &[u64]) -> Option<u64> {
        let mut hull = self.uses[n].hull.clone()?;
        for met in self.met.iter().filter(|m| cells.contains(&m.at)) {
            let same = hull.iter().zip(&met.frames).take_while(|(a, b)| a == b);
            let same = same.count();
            hull.truncate(same);
        }
        hull.last().map(|f| f.function)
    }

    fn bytes(&mut self, path: &str) -> Option<Vec<u8>> {
        if let Some(written) = self.uses.iter().find(|f| f.written && same(&f.path, path)) {
            return Some(written.bytes.clone());
        }
        if let Some((_, bytes)) = self.instead.iter().find(|f| ends(path, &f.0)) {
            return Some(bytes.clone());
        }
        let disk = self.disk;
        let read = || {
            disk.look(path)
                .filter(|(folder, size)| !folder && *size <= LARGEST)?;
            disk.read(path)
        };
        self.kept
            .entry(path.to_owned())
            .or_insert_with(read)
            .clone()
    }

    fn look(&mut self, path: &str) -> Option<(bool, u64)> {
        if let Some(written) = self.uses.iter().find(|f| f.written && same(&f.path, path)) {
            return Some((false, written.bytes.len() as u64));
        }
        if let Some((_, bytes)) = self.instead.iter().find(|f| ends(path, &f.0)) {
            return Some((false, bytes.len() as u64));
        }
        self.disk.look(path)
    }

    fn open(&mut self, path: &str, write: bool, append: bool, how: u64) -> Option<u64> {
        const NEW: u64 = 1;
        const ALWAYS_NEW: u64 = 2;
        const EXISTING: u64 = 3;
        const ALWAYS: u64 = 4;
        const EMPTIED: u64 = 5;
        if self.uses.len() >= MOST_FILES {
            return None;
        }
        let known = self
            .uses
            .iter()
            .position(|f| same(&f.path, path) && f.written == write);
        let there = match how {
            ALWAYS_NEW | EMPTIED => None,
            // A check whether the name is free would end the run too early.
            NEW => None,
            _ => self.bytes(path),
        };
        if there.is_none() && (how == EXISTING || !write && how != ALWAYS) {
            let by = self.frames.last().map_or(0, |f| f.function);
            self.missed.push((path.to_owned(), by));
            return None;
        }
        let file = known.unwrap_or_else(|| {
            self.uses.push(FileUse {
                path: path.to_owned(),
                written: write,
                opened_by: self.frames.last().map_or(0, |f| f.function),
                ..FileUse::default()
            });
            self.uses.len() - 1
        });
        self.uses[file].bytes = there.unwrap_or_default();
        self.uses[file].done_by(&self.frames);
        let handle = FIRST_HANDLE + 4 * (self.handles.len() as u64 + 1);
        self.handles.insert(
            handle,
            Handle {
                file,
                at: 0,
                append,
            },
        );
        Some(handle)
    }
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether `path` ends with this one.
pub(super) fn ends(path: &str, with: &str) -> bool {
    let from = path.len().checked_sub(with.len());
    from.and_then(|i| path.get(i..))
        .is_some_and(|end| same(end, with))
}

/// Whether `name` fits a search such as `*.sav`.
fn fits(name: &[u8], pattern: &[u8]) -> bool {
    match (name, pattern) {
        (_, []) => name.is_empty(),
        (_, [b'*', rest @ ..]) => (0..=name.len()).any(|i| fits(&name[i..], rest)),
        ([_, name @ ..], [b'?', rest @ ..]) => fits(name, rest),
        ([a, name @ ..], [b, rest @ ..]) => a.eq_ignore_ascii_case(b) && fits(name, rest),
        _ => false,
    }
}

/// The folder that the game's short paths start from, out of its process parameters.
fn folder(space: &mut Space<'_>) -> Option<String> {
    let thread = space.world().source().thread();
    let process = space.u64(thread + 0x60)?;
    let parameters = space.u64(process + 0x20)?;
    let bytes = u64::from(space.u32(parameters + 0x38)? & 0xFFFF);
    let at = space.u64(parameters + 0x40)?;
    let mut text = vec![0; bytes as usize];
    space.read(at, &mut text).then(|| utf16(&text))
}

fn utf16(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or('\u{FFFD}'))
        .collect()
}

/// The path at `at`, as a full one. None when there is no text, or it is no file: a device or
/// a pipe must not be opened, not even to be read.
fn path(space: &mut Space<'_>, at: u64, wide: bool) -> Option<String> {
    const LONGEST: u64 = 1024;
    let mut bytes = Vec::new();
    for i in 0..LONGEST {
        let mut unit = [0; 2];
        let unit = if wide { &mut unit[..] } else { &mut unit[..1] };
        let size = unit.len() as u64;
        if !space.read(at + i * size, unit) {
            return None;
        }
        if unit.iter().all(|&b| b == 0) {
            break;
        }
        bytes.extend_from_slice(unit);
    }
    let text = if wide {
        utf16(&bytes)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    if text.is_empty() || text.chars().any(|c| c < ' ') {
        return None;
    }
    let text = text.replace('/', "\\");
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let drive =
        |t: &str| t.as_bytes().get(1) == Some(&b':') && t.as_bytes()[0].is_ascii_alphabetic();
    let full = if drive(text) {
        text.to_owned()
    } else if text.starts_with(r"\\") {
        return None;
    } else {
        let files = space.files.as_ref()?;
        let home = match files.folder.clone() {
            Some(home) => home,
            None => {
                let home = folder(space).filter(|f| drive(f))?;
                space.files.as_mut()?.folder = Some(home.clone());
                home
            }
        };
        match text.strip_prefix('\\') {
            Some(rest) => format!("{}\\{rest}", &home[..2]),
            None => format!("{}\\{text}", home.trim_end_matches('\\')),
        }
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in full.split('\\') {
        match part {
            "" | "." => {}
            ".." if parts.len() > 1 => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let device = |p: &&str| {
        let stem = p.split('.').next().unwrap_or_default().to_ascii_uppercase();
        let port = |s: &str| stem.len() == 4 && stem.starts_with(s);
        ["CON", "NUL", "AUX", "PRN", "CONIN$", "CONOUT$"].contains(&stem.as_str())
            || port("COM")
            || port("LPT")
    };
    (!parts[1..].iter().any(|p| device(p) || p.contains(':'))).then(|| parts.join("\\"))
}

/// Answers a call from the registers and leaves the result there. Returns what that costs, in
/// instructions, or `None` when the run ends here.
pub(super) fn answer(call: Call, cpu: &mut Cpu, space: &mut Space<'_>) -> Option<u64> {
    let (a, b, c, d) = (cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[R8], cpu.gpr[R9]);
    let stack = cpu.gpr[RSP];
    let fifth = space.u64(stack + 0x28).unwrap_or(0);
    // Not `<=`: the stack points at the return address of this very call.
    space.files.as_mut()?.leave(stack);
    let mut cost = 16;
    let put = |space: &mut Space<'_>, at: u64, bytes: &[u8]| at == 0 || space.write(at, bytes);
    let word = |n: u64| (n as u32).to_le_bytes();
    let result = match call {
        Call::Open { .. } | Call::Open2 => {
            const WRITES: u64 = 0x4000_0000 | 0x1000_0000 | 2 | 4;
            let (wide, how) = match call {
                Call::Open { wide } => (wide, fifth),
                _ => (true, d),
            };
            let append = b & 4 != 0 && b & (0x4000_0000 | 0x1000_0000 | 2) == 0;
            let opened = path(space, a, wide).and_then(|p| {
                space
                    .files
                    .as_mut()?
                    .open(&p, b & WRITES != 0, append, how & 7)
            });
            opened.unwrap_or_else(|| failed(space, NO_HANDLE))
        }
        Call::Read => {
            let from = overlapped(space, fifth).or_else(|| files_at(space, a));
            let files = space.files.as_mut()?;
            let Some(handle) = files.handles.get_mut(&a) else {
                // The console, or a file that was open before the copy was taken.
                put(space, d, &word(0));
                cpu.gpr[RAX] = failed(space, 0);
                return Some(cost);
            };
            let file = &mut files.uses[handle.file];
            let from = from.unwrap_or(0).min(file.bytes.len() as u64) as usize;
            let to = (from + (c as u32 as usize)).min(file.bytes.len());
            let part = file.bytes[from..to].to_vec();
            handle.at = to as u64;
            file.read += part.len() as u64;
            file.done_by(&files.frames);
            cost += part.len() as u64 / 32;
            if !space.write(b, &part) || !put(space, d, &word(part.len() as u64)) {
                return None;
            }
            // A buffer of this run says nothing. The game's own memory is where it was loaded to.
            let own = !space.is_scratch(b);
            if let Some(files) = space.files.as_mut().filter(|f| own && f.seeks(true)) {
                files.meet_block(b, &part);
            }
            finish(space, fifth, part.len() as u64);
            1
        }
        Call::Write => {
            let count = u64::from(c as u32);
            let from = overlapped(space, fifth).or_else(|| files_at(space, a));
            let mut part = vec![0; (count as usize).min(MOST_WRITTEN)];
            if !space.read(b, &mut part) {
                return None;
            }
            // A game may write its objects as they are, without a buffer.
            let own = !space.is_scratch(b);
            let files = space.files.as_mut()?;
            if own && files.seeks(false) {
                files.meet_block(b, &part);
            }
            if let Some(handle) = files.handles.get_mut(&a) {
                let file = &mut files.uses[handle.file];
                let from = if handle.append {
                    file.bytes.len()
                } else {
                    from.unwrap_or(0) as usize
                };
                let to = from + part.len();
                if to > MOST_WRITTEN {
                    return None;
                }
                if file.bytes.len() < to {
                    file.bytes.resize(to, 0);
                }
                file.bytes[from..to].copy_from_slice(&part);
                handle.at = to as u64;
                file.wrote += part.len() as u64;
                file.done_by(&files.frames);
            }
            cost += count / 32;
            put(space, d, &word(count));
            finish(space, fifth, count);
            1
        }
        Call::Close => {
            let files = space.files.as_mut()?;
            // The number stays taken, so that no later file is mixed up with this one.
            if let Some(handle) = files.handles.get(&a) {
                files.uses[handle.file].done_by(&files.frames);
                files.uses[handle.file].closed = true;
            }
            1
        }
        Call::Seek | Call::SeekEx => {
            let by = match call {
                Call::SeekEx => b as i64,
                _ if c == 0 => i64::from(b as i32),
                _ => i64::from(space.u32(c)?) << 32 | i64::from(b as u32),
            };
            let files = space.files.as_mut()?;
            let Some(handle) = files.handles.get_mut(&a) else {
                cpu.gpr[RAX] = failed(space, if call == Call::Seek { 0xFFFF_FFFF } else { 0 });
                return Some(cost);
            };
            let start = match d as u32 {
                0 => 0,
                1 => handle.at,
                _ => files.uses[handle.file].bytes.len() as u64,
            };
            handle.at = start.saturating_add_signed(by);
            let at = handle.at;
            if call == Call::SeekEx {
                put(space, c, &at.to_le_bytes());
                1
            } else {
                put(space, c, &word(at >> 32));
                at & 0xFFFF_FFFF
            }
        }
        Call::Size | Call::SizeEx | Call::Info | Call::InfoEx => {
            let files = space.files.as_ref()?;
            let Some(handle) = files.handles.get(&a) else {
                cpu.gpr[RAX] = failed(space, if call == Call::Size { 0xFFFF_FFFF } else { 0 });
                return Some(cost);
            };
            let size = files.uses[handle.file].bytes.len() as u64;
            match call {
                Call::Size => {
                    put(space, b, &word(size >> 32));
                    size & 0xFFFF_FFFF
                }
                Call::SizeEx => u64::from(put(space, b, &size.to_le_bytes())),
                Call::Info => {
                    let mut info = [0; 52];
                    info[0] = 0x80;
                    info[32..36].copy_from_slice(&word(size >> 32));
                    info[36..40].copy_from_slice(&word(size));
                    info[40] = 1;
                    u64::from(space.write(b, &info))
                }
                _ => {
                    let mut info = [0; 24];
                    if b == 1 {
                        info[..8].copy_from_slice(&size.to_le_bytes());
                        info[8..16].copy_from_slice(&size.to_le_bytes());
                        info[16] = 1;
                    }
                    let len = (d as usize).min(info.len());
                    u64::from(space.write(c, &info[..len]))
                }
            }
        }
        Call::Type => {
            let ours = space.files.as_ref()?.handles.contains_key(&a);
            if ours {
                1
            } else {
                2
            }
        }
        Call::Attributes { wide } => {
            let found = path(space, a, wide).and_then(|p| space.files.as_mut()?.look(&p));
            match found {
                Some((folder, _)) => attributes(folder),
                None => failed(space, 0xFFFF_FFFF),
            }
        }
        Call::AttributesEx { wide } => {
            let found = path(space, a, wide).and_then(|p| space.files.as_mut()?.look(&p));
            match found {
                Some((folder, size)) => {
                    let mut info = [0; 36];
                    info[0] = attributes(folder) as u8;
                    info[28..32].copy_from_slice(&word(size >> 32));
                    info[32..36].copy_from_slice(&word(size));
                    u64::from(space.write(c, &info))
                }
                None => failed(space, 0),
            }
        }
        Call::Move { wide } | Call::Copy { wide } => {
            let (from, to) = (path(space, a, wide), path(space, b, wide));
            rename(space, from?, to?, matches!(call, Call::Copy { .. }));
            1
        }
        Call::Replace => {
            let (to, from) = (path(space, a, true), path(space, b, true));
            rename(space, from?, to?, false);
            1
        }
        Call::Delete { .. } | Call::Fine | Call::FindClose => 1,
        Call::FindFirst { wide } => {
            let asked = path(space, a, wide);
            // `FindFirstFileEx` has a small number there, and the answer goes to its third.
            let into = if b < 0x1_0000 { c } else { b };
            let found = asked.and_then(|asked| {
                let (home, pattern) = asked.rsplit_once('\\')?;
                let pattern = if pattern == "*.*" { "*" } else { pattern };
                let files = space.files.as_mut()?;
                let mut all = files.disk.list(home);
                all.retain(|(name, _, _)| fits(name.as_bytes(), pattern.as_bytes()));
                all.reverse();
                (!all.is_empty()).then_some(all)
            });
            match found {
                Some(all) => {
                    let files = space.files.as_mut()?;
                    files.searches.push(all);
                    let handle = FIRST_SEARCH + 4 * files.searches.len() as u64;
                    tell_next(space, handle, into, wide);
                    handle
                }
                None => failed(space, NO_HANDLE),
            }
        }
        Call::FindNext { wide } => {
            if tell_next(space, a, b, wide) {
                1
            } else {
                error(space, 18);
                0
            }
        }
        Call::Waited => {
            let done = space.u64(b + 8).unwrap_or(0);
            put(space, c, &word(done));
            1
        }
    };
    cpu.gpr[RAX] = result;
    Some(cost)
}

fn attributes(folder: bool) -> u64 {
    if folder {
        0x10
    } else {
        0x80
    }
}

fn error(space: &mut Space<'_>, number: u32) {
    let thread = space.world().source().thread();
    space.write(thread + 0x68, &number.to_le_bytes());
}

/// Notes that the file was not found, and passes on what the call returns then.
fn failed(space: &mut Space<'_>, result: u64) -> u64 {
    error(space, 2);
    result
}

/// Where the next read or write of an open file is.
fn files_at(space: &Space<'_>, handle: u64) -> Option<u64> {
    space.files.as_ref()?.handles.get(&handle).map(|h| h.at)
}

/// The place in the file that an `OVERLAPPED` asks for.
fn overlapped(space: &mut Space<'_>, at: u64) -> Option<u64> {
    if at == 0 {
        return None;
    }
    space.u64(at + 16)
}

/// Says in an `OVERLAPPED` that it is done.
fn finish(space: &mut Space<'_>, at: u64, bytes: u64) {
    if at != 0 {
        space.write(at, &0u64.to_le_bytes());
        space.write(at + 8, &bytes.to_le_bytes());
    }
}

fn rename(space: &mut Space<'_>, from: String, to: String, copy: bool) {
    let Some(files) = space.files.as_mut() else {
        return;
    };
    let frames = std::mem::take(&mut files.frames);
    if let Some(i) = files
        .uses
        .iter()
        .position(|f| f.written && same(&f.path, &from))
    {
        files.uses[i].done_by(&frames);
        if copy {
            let mut second = files.uses[i].clone();
            second.path = to;
            files.uses.push(second);
        } else {
            files.uses[i].path = to;
        }
    }
    files.frames = frames;
}

fn tell_next(space: &mut Space<'_>, search: u64, into: u64, wide: bool) -> bool {
    let next = (|| {
        let i = (search.checked_sub(FIRST_SEARCH + 4)? / 4) as usize;
        space.files.as_mut()?.searches.get_mut(i)?.pop()
    })();
    let Some((name, folder, size)) = next else {
        return false;
    };
    let mut data = vec![0; if wide { 592 } else { 320 }];
    data[0] = attributes(folder) as u8;
    data[28..32].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    data[32..36].copy_from_slice(&(size as u32).to_le_bytes());
    if wide {
        for (i, unit) in name.encode_utf16().take(259).enumerate() {
            data[44 + i * 2..][..2].copy_from_slice(&unit.to_le_bytes());
        }
    } else {
        let name = &name.as_bytes()[..name.len().min(259)];
        data[44..44 + name.len()].copy_from_slice(name);
    }
    space.write(into, &data)
}
