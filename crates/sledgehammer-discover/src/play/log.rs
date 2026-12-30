//! The two large files of a session.
//!
//! `changes.bin` has one compressed piece for each look over the memory. When the recorder is
//! ended by force, only the last piece is lost. `memory.bin` has the game's memory as it was at
//! the end, which [`Saved`] reads like a running game.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::OnceLock;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use sledgehammer_emu::frozen::{Region, Source};

use super::pages::Pages;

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

fn pack(piece: &[u8]) -> std::io::Result<Vec<u8>> {
    // Reserve the length prefix in the destination instead of copying each
    // compressed block into a second buffer.
    let mut packed = ZlibEncoder::new(vec![0; 8], Compression::fast());
    packed.write_all(piece)?;
    let mut packed = packed.finish()?;
    let size = (packed.len() - 8) as u32;
    packed[..4].copy_from_slice(&size.to_le_bytes());
    packed[4..8].copy_from_slice(&(piece.len() as u32).to_le_bytes());
    Ok(packed)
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
        // A count of groups alone doesn't bound the size of a noisy sweep.
        let mut pending = all;
        let mut piece = Vec::new();
        while !pending.is_empty() {
            let mut size = 0;
            let count = pending
                .iter()
                .take(4096)
                .take_while(|group| {
                    size += 20 + group.words.len() * 10;
                    size <= 1 << 20
                })
                .count()
                .max(1);
            let (some, rest) = pending.split_at(count);
            pending = rest;
            piece.clear();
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
            let packed = pack(&piece)?;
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
    save_with(path, regions, images, pieces, |one, piece| {
        piece.extend(one.at.to_le_bytes());
        piece.extend(one.pages.to_le_bytes());
        for page in (0..16).filter(|p| one.pages >> p & 1 == 1) {
            piece.extend(&one.bytes[page * PAGE..(page + 1) * PAGE]);
        }
        Ok(())
    })
}

/// Only the current batch needs its pages materialized, even when the source
/// is sparse, on disk, or a mix of read-only and changing data.
pub(super) fn save_with<T: Sync>(
    path: &Path,
    regions: &[Region],
    images: &[(u64, u64)],
    pieces: &[T],
    append: impl Fn(&T, &mut Vec<u8>) -> std::io::Result<()> + Sync,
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
    file.write_all(&pack(&head)?)?;
    // Each worker stages up to 1 MiB of raw pages plus compressed copies. Leave
    // processors and memory for the game during periodic background saves.
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(4);
    // One rendezvous per worker keeps output ordered without an unbounded queue
    // or thousands of short-lived threads on multi-GiB checkpoints.
    const BATCH: usize = 16;
    let append = &append;
    let count = pieces.len().div_ceil(BATCH);
    let workers = threads.min(count);
    std::thread::scope(|scope| {
        let mut queues = Vec::new();
        for id in 0..workers {
            let (send, receive) = std::sync::mpsc::sync_channel(0);
            queues.push(receive);
            scope.spawn(move || {
                let mut piece = Vec::with_capacity(BATCH * (CHUNK + 10));
                for some in pieces.chunks(BATCH).skip(id).step_by(workers) {
                    piece.clear();
                    let result = some
                        .iter()
                        .try_for_each(|one| append(one, &mut piece))
                        .and_then(|()| pack(&piece));
                    if send.send(result).is_err() {
                        break;
                    }
                }
            });
        }
        for i in 0..count {
            let piece = queues[i % workers]
                .recv()
                .map_err(|_| std::io::Error::other("checkpoint worker stopped"))??;
            file.write_all(&piece)?;
        }
        file.flush()
    })
}

/// The game's memory as it was at the end of a session.
pub struct Saved {
    regions: Vec<Region>,
    modules: Vec<u64>,
    /// Where the program and its libraries begin and end, the program first.
    pub images: Vec<(u64, u64)>,
    chunks: BTreeMap<u64, SavedChunk>,
}

struct SavedChunk {
    valid: u16,
    data: Pages,
    // Only the public borrowed-slice iterator requires full backing storage.
    // Normal reads and the learner use the packed representation directly.
    flat: OnceLock<Box<[u8]>>,
}

impl SavedChunk {
    fn bytes(&self) -> &[u8] {
        if let Some(bytes) = self.flat.get() {
            return bytes;
        }
        match self.data.contiguous() {
            std::borrow::Cow::Borrowed(bytes) => bytes,
            std::borrow::Cow::Owned(bytes) => self.flat.get_or_init(|| bytes.into_boxed_slice()),
        }
    }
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
                let end = at + pages.count_ones() as usize * PAGE;
                let bytes = piece.get(at..end).ok_or_else(damaged)?;
                chunks.insert(
                    chunk,
                    SavedChunk {
                        valid: pages,
                        data: Pages::from_checkpoint(pages, bytes),
                        flat: OnceLock::new(),
                    },
                );
                at = end;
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
    /// Sparse chunks are expanded and retained when visited through this iterator.
    pub fn chunks(&self) -> impl Iterator<Item = (u64, u16, &[u8])> {
        self.chunks.iter().map(|(at, c)| (*at, c.valid, c.bytes()))
    }

    pub(super) fn compact_chunks(&self) -> impl Iterator<Item = (u64, u16, &Pages)> {
        self.chunks.iter().map(|(at, c)| (*at, c.valid, &c.data))
    }

    /// Bytes of page data retained in RAM, excluding index and tracking metadata.
    #[must_use]
    pub fn payload_bytes(&self) -> u64 {
        self.chunks
            .values()
            .map(|chunk| chunk.data.len() + chunk.flat.get().map_or(0, |bytes| bytes.len() as u64))
            .sum()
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
            let Some(chunk) = self.chunks.get(&(at - inside as u64)) else {
                return false;
            };
            let page = inside / PAGE;
            if chunk.valid >> page & 1 == 0 {
                return false;
            }
            let offset = inside % PAGE;
            let count = (PAGE - offset).min(into.len() - done);
            into[done..done + count]
                .copy_from_slice(&chunk.data.page(page)[offset..offset + count]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_replay_distinguishes_zero_pages_from_holes_and_preserves_flat_views() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory.bin");
        let mut mixed = vec![0; CHUNK];
        mixed[PAGE * 2..PAGE * 3].fill(77);
        mixed[PAGE * 15..].fill(33);
        let full = vec![9; CHUNK];
        let empty = vec![0; CHUNK];
        let pieces = [
            Piece {
                at: 0,
                pages: 0x8007,
                bytes: &mixed,
            },
            Piece {
                at: CHUNK as u64,
                pages: u16::MAX,
                bytes: &full,
            },
            Piece {
                at: 2 * CHUNK as u64,
                pages: u16::MAX,
                bytes: &empty,
            },
        ];
        save(&path, &[], &[], &pieces).unwrap();
        let saved = Saved::open(&path).unwrap();
        let payload = (2 * PAGE + CHUNK) as u64;
        assert_eq!(saved.payload_bytes(), payload);
        let mut word = [255; 8];
        assert!(saved.read((2 * PAGE - 4) as u64, &mut word));
        assert_eq!(word, [0, 0, 0, 0, 77, 77, 77, 77]);
        assert!(!saved.read((3 * PAGE - 4) as u64, &mut word));
        assert!(saved.read((CHUNK - 4) as u64, &mut word));
        assert_eq!(word, [33, 33, 33, 33, 9, 9, 9, 9]);
        for ((at, mask, data), piece) in saved.compact_chunks().zip(&pieces) {
            assert_eq!((at, mask), (piece.at, piece.pages));
            assert_eq!(data.contiguous().as_ref(), piece.bytes);
        }
        assert_eq!(saved.payload_bytes(), payload);
        for ((at, mask, bytes), piece) in saved.chunks().zip(&pieces) {
            assert_eq!((at, mask, bytes), (piece.at, piece.pages, piece.bytes));
        }
        assert_eq!(saved.payload_bytes(), payload + CHUNK as u64);
    }

    #[test]
    fn a_dense_trace_is_bounded_and_round_trips_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.bin");
        let groups = (0..18)
            .map(|i| Changed {
                chunk: i * CHUNK as u64,
                before: 100,
                after: 200,
                words: (0..(CHUNK / 4) as u16)
                    .map(|w| (w, u32::from(w), i as u32))
                    .collect(),
            })
            .collect::<Vec<_>>();
        let mut output = Writer::create(&path).unwrap();
        output.look(&groups).unwrap();
        assert_eq!(output.bytes, path.metadata().unwrap().len());
        let mut input = open(&path, CHANGES).unwrap();
        let mut blocks = 0;
        while let Some(piece) = get(&mut input).unwrap() {
            assert!(piece.len() <= 1 << 20);
            blocks += 1;
        }
        assert!(blocks >= 3);
        let mut index = 0;
        read(&path, |group| {
            assert_eq!(*group, groups[index]);
            index += 1;
        })
        .unwrap();
        assert_eq!(index, groups.len());
    }

    #[test]
    fn a_failed_checkpoint_releases_every_waiting_worker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("failed.bin");
        let result = save_with(
            &path,
            &[],
            &[],
            &(0..500).collect::<Vec<_>>(),
            |i, bytes| {
                if *i == 31 {
                    return Err(std::io::Error::other("scratch read failed"));
                }
                bytes.push(*i as u8);
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().to_string(), "scratch read failed");
    }
}
