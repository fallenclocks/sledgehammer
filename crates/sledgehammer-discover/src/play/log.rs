//! The two large files of a session.
//!
//! `changes.bin` has one compressed piece for each look over the memory. When the recorder is
//! ended by force, only the last piece is lost. `memory.bin` has the game's memory as it was at
//! the end, which [`Saved`] reads like a running game.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use sledgehammer_emu::frozen::{Region, Source};

/// Bytes that are kept together, always at a multiple of this.
pub const CHUNK: usize = 64 << 10;
/// Bytes of a page.
pub const PAGE: usize = 4096;

const CHANGES: &[u8; 8] = b"SHPLAYC1";
const MEMORY: &[u8; 8] = b"SHPLAYM1";
/// Largest piece that is read. A file with more is damaged.
const LARGEST: u32 = 1 << 30;

/// A 32-bit number that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Change {
    /// Its address.
    pub at: u64,
    /// The last look that saw the old number.
    pub before: u32,
    /// The first look that saw the new one.
    pub after: u32,
    /// The old number.
    pub old: u32,
    /// The new number.
    pub new: u32,
}

/// The changes of one chunk in one look.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changed {
    /// Address of the chunk.
    pub chunk: u64,
    /// When the chunk was looked at before.
    pub before: u32,
    /// And now.
    pub after: u32,
    /// Which number of the chunk changed, from what and to what.
    pub words: Vec<(u16, u32, u32)>,
}

fn put(to: &mut impl Write, piece: &[u8]) -> std::io::Result<()> {
    let mut packed = ZlibEncoder::new(Vec::new(), Compression::fast());
    packed.write_all(piece)?;
    let packed = packed.finish()?;
    to.write_all(&(packed.len() as u32).to_le_bytes())?;
    to.write_all(&(piece.len() as u32).to_le_bytes())?;
    to.write_all(&packed)
}

/// The next piece, or none at the end of the file and where it was cut off.
fn get(from: &mut impl Read) -> Result<Option<Vec<u8>>, String> {
    let mut sizes = [0; 8];
    if from.read_exact(&mut sizes).is_err() {
        return Ok(None);
    }
    let [packed, whole] = [0, 4].map(|at| le32(&sizes, at));
    if packed > LARGEST || whole > LARGEST {
        return Err("the file is damaged".into());
    }
    let mut bytes = vec![0; packed as usize];
    if from.read_exact(&mut bytes).is_err() {
        return Ok(None);
    }
    let mut piece = Vec::with_capacity(whole as usize);
    (ZlibDecoder::new(bytes.as_slice()).take(u64::from(whole) + 1))
        .read_to_end(&mut piece)
        .map_err(|e| e.to_string())?;
    if piece.len() != whole as usize {
        return Err("the file is damaged".into());
    }
    Ok(Some(piece))
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

fn open(path: &Path, magic: &[u8; 8]) -> Result<BufReader<File>, String> {
    let told = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut file = BufReader::with_capacity(1 << 20, File::open(path).map_err(told)?);
    let mut start = [0; 8];
    file.read_exact(&mut start).map_err(told)?;
    if &start != magic {
        return Err(format!("{}: not a file of a session", path.display()));
    }
    Ok(file)
}

/// Writes `changes.bin`.
pub struct Writer {
    file: BufWriter<File>,
    /// Bytes in the file.
    pub bytes: u64,
}

impl Writer {
    /// Begins the file.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn create(path: &Path) -> std::io::Result<Self> {
        let mut file = BufWriter::new(File::create(path)?);
        file.write_all(CHANGES)?;
        Ok(Self { file, bytes: 8 })
    }

    /// Writes what one look found. Many go into pieces of their own, so that reading them back
    /// does not need all at once.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn look(&mut self, all: &[Changed]) -> std::io::Result<()> {
        for some in all.chunks(4096) {
            let mut piece = Vec::new();
            for one in some {
                piece.extend(one.chunk.to_le_bytes());
                piece.extend(one.before.to_le_bytes());
                piece.extend(one.after.to_le_bytes());
                piece.extend((one.words.len() as u32).to_le_bytes());
                // Alike beside alike packs better.
                piece.extend(one.words.iter().flat_map(|w| w.0.to_le_bytes()));
                piece.extend(one.words.iter().flat_map(|w| w.1.to_le_bytes()));
                piece.extend(one.words.iter().flat_map(|w| w.2.to_le_bytes()));
            }
            let mut packed = Vec::new();
            put(&mut packed, &piece)?;
            self.file.write_all(&packed)?;
            self.bytes += packed.len() as u64;
        }
        self.file.flush()
    }
}

/// Reads `changes.bin` and gives each chunk to `each`.
///
/// # Errors
/// When the file cannot be read. One that was cut off gives what is there.
pub fn read(path: &Path, mut each: impl FnMut(&Changed)) -> Result<(), String> {
    let mut file = open(path, CHANGES)?;
    let damaged = || format!("{}: the file is damaged", path.display());
    let mut one = Changed::default();
    while let Some(piece) = get(&mut file)? {
        let mut at = 0;
        while at < piece.len() {
            let count = match piece.get(at..at + 20) {
                Some(head) => le32(head, 16) as usize,
                None => return Err(damaged()),
            };
            one.chunk = le64(&piece, at);
            one.before = le32(&piece, at + 8);
            one.after = le32(&piece, at + 12);
            at += 20;
            if count > CHUNK / 4 || at + count * 10 > piece.len() {
                return Err(damaged());
            }
            let (olds, news) = (at + count * 2, at + count * 6);
            one.words.clear();
            one.words.extend((0..count).map(|i| {
                let place = u16::from_le_bytes([piece[at + i * 2], piece[at + i * 2 + 1]]);
                (
                    place,
                    le32(&piece, olds + i * 4),
                    le32(&piece, news + i * 4),
                )
            }));
            if one.words.iter().any(|w| usize::from(w.0) >= CHUNK / 4) {
                return Err(damaged());
            }
            at += count * 10;
            each(&one);
        }
    }
    Ok(())
}

/// A chunk of memory, with the pages of it that the game has.
pub struct Piece<'a> {
    /// Its address.
    pub at: u64,
    /// A bit for each page.
    pub pages: u16,
    /// What is in it.
    pub bytes: &'a [u8],
}

/// Writes `memory.bin`: the chunks, on all cores, and where everything is.
///
/// # Errors
/// When it cannot be written.
pub fn save(
    path: &Path,
    regions: &[Region],
    images: &[(u64, u64)],
    pieces: &[Piece<'_>],
) -> std::io::Result<()> {
    let mut file = BufWriter::with_capacity(1 << 20, File::create(path)?);
    file.write_all(MEMORY)?;
    let mut head = Vec::new();
    head.extend((images.len() as u32).to_le_bytes());
    for i in images {
        head.extend(i.0.to_le_bytes());
        head.extend(i.1.to_le_bytes());
    }
    for r in regions {
        head.extend(r.start.to_le_bytes());
        head.extend(r.len.to_le_bytes());
        let flags = [r.writable, r.executable, r.private];
        head.push((0..3).map(|i| u8::from(flags[i]) << i).sum());
    }
    put(&mut file, &head)?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    // As many at once as are packed at the same time, so that little waits in memory.
    for some in pieces.chunks(64 * threads) {
        let packed = std::thread::scope(|scope| {
            let jobs: Vec<_> = (some.chunks(64))
                .map(|some| {
                    scope.spawn(move || {
                        let mut piece = Vec::with_capacity(some.len() * (CHUNK + 10));
                        for one in some {
                            piece.extend(one.at.to_le_bytes());
                            piece.extend(one.pages.to_le_bytes());
                            for page in (0..16).filter(|p| one.pages >> p & 1 == 1) {
                                piece.extend(&one.bytes[page * PAGE..(page + 1) * PAGE]);
                            }
                        }
                        let mut packed = Vec::new();
                        put(&mut packed, &piece).map(|()| packed)
                    })
                })
                .collect();
            let done = jobs.into_iter().map(|job| {
                (job.join()).unwrap_or_else(|_| Err(std::io::Error::other("packing failed")))
            });
            done.collect::<std::io::Result<Vec<_>>>()
        })?;
        for piece in packed {
            file.write_all(&piece)?;
        }
    }
    file.flush()
}

/// The game's memory as it was at the end of a session.
pub struct Saved {
    regions: Vec<Region>,
    modules: Vec<u64>,
    /// Where the program and its libraries begin and end, the program first.
    pub images: Vec<(u64, u64)>,
    chunks: BTreeMap<u64, (u16, Box<[u8]>)>,
}

impl Saved {
    /// Reads `memory.bin`.
    ///
    /// # Errors
    /// When the file cannot be read.
    pub fn open(path: &Path) -> Result<Self, String> {
        let damaged = || format!("{}: the file is damaged", path.display());
        let mut file = open(path, MEMORY)?;
        let head = get(&mut file)?.ok_or_else(damaged)?;
        let count = head.get(..4).map(|h| le32(h, 0) as usize);
        let count = count.filter(|n| 4 + n * 16 <= head.len());
        let start = 4 + count.ok_or_else(damaged)? * 16;
        let images: Vec<(u64, u64)> = (head[4..start].as_chunks::<16>().0.iter())
            .map(|i| (le64(i, 0), le64(i, 8)))
            .collect();
        let regions = (head[start..].as_chunks::<17>().0.iter())
            .map(|r| Region {
                start: le64(r, 0),
                len: le64(r, 8),
                writable: r[16] & 1 != 0,
                executable: r[16] & 2 != 0,
                private: r[16] & 4 != 0,
            })
            .collect();
        let mut chunks = BTreeMap::new();
        while let Some(piece) = get(&mut file)? {
            let mut at = 0;
            while at < piece.len() {
                let head = piece.get(at..at + 10).ok_or_else(damaged)?;
                let (chunk, pages) = (le64(head, 0), u16::from_le_bytes([head[8], head[9]]));
                at += 10;
                let mut bytes = vec![0; CHUNK].into_boxed_slice();
                for page in (0..16).filter(|p| pages >> p & 1 == 1) {
                    let from = piece.get(at..at + PAGE).ok_or_else(damaged)?;
                    bytes[page * PAGE..(page + 1) * PAGE].copy_from_slice(from);
                    at += PAGE;
                }
                chunks.insert(chunk, (pages, bytes));
            }
        }
        Ok(Self {
            regions,
            modules: images.iter().map(|i| i.0).collect(),
            images,
            chunks,
        })
    }

    /// Every chunk, with a bit for each page of it that the game has.
    pub fn chunks(&self) -> impl Iterator<Item = (u64, u16, &[u8])> {
        self.chunks.iter().map(|(at, c)| (*at, c.0, &*c.1))
    }
}

impl Source for Saved {
    fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let mut done = 0;
        while done < into.len() {
            let Some(at) = address.checked_add(done as u64) else {
                return false;
            };
            let inside = (at % CHUNK as u64) as usize;
            let Some((pages, bytes)) = self.chunks.get(&(at - inside as u64)) else {
                return false;
            };
            if pages >> (inside / PAGE) & 1 == 0 {
                return false;
            }
            let count = (PAGE - inside % PAGE).min(into.len() - done);
            into[done..done + count].copy_from_slice(&bytes[inside..inside + count]);
            done += count;
        }
        true
    }

    fn modules(&self) -> &[u64] {
        &self.modules
    }

    /// Nothing is run in it.
    fn thread(&self) -> u64 {
        0
    }
}
