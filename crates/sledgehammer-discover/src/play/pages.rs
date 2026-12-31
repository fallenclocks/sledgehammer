//! Compact page payloads. A readable zero page and a missing page are different:
//! the caller keeps the readability mask even when no bytes need storing.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

use super::log::{CHUNK, PAGE};

static ZERO: [u8; PAGE] = [0; PAGE];

#[cfg(test)]
#[test]
fn sparse_payload_matches_a_flat_copy_as_masks_change() {
    let mut packed = Pages::default();
    let mut expected = vec![[0; PAGE]; 16];
    for step in 0..320u16 {
        let valid = (0xdedf_u16 ^ step).rotate_left(u32::from(step % 16));
        let dirty = step.wrapping_mul(17_287) & valid;
        let mut new = vec![[0; PAGE]; 16];
        for page in 0..16 {
            if valid & (1 << page) == 0 {
                expected[page] = ZERO;
            } else if dirty & (1 << page) != 0 {
                if (page + usize::from(step)) % 3 != 0 {
                    new[page].fill((step as u8).max(1));
                }
                expected[page] = new[page];
            }
        }
        packed.update(valid, dirty, |p| &new[p]);
        for (i, page) in expected.iter().enumerate() {
            assert_eq!(packed.page(i), page);
        }
        assert_eq!(
            packed.len() as usize,
            expected.iter().filter(|p| **p != ZERO).count() * PAGE
        );
    }
}

#[derive(Clone, Default)]
pub(super) struct Pages {
    nonzero: u16,
    bytes: Box<[u8]>,
}

/// A changing chunk stays directly accessible. Try compressing a quiet chunk
/// only once per version. A poor ratio should not cost CPU on every sweep.
#[derive(Default)]
pub(super) struct LivePages {
    data: Pages,
    tried: bool,
    saved: usize,
}

impl LivePages {
    pub(super) fn len(&self) -> u64 {
        self.data.len()
    }

    pub(super) fn saved(&self) -> u64 {
        self.saved as u64
    }

    pub(super) fn quiet(&mut self) {
        if self.tried || self.data.bytes.len() < PAGE {
            return;
        }
        self.tried = true;
        let packed = lz4_flex::block::compress(&self.data.bytes);
        if packed.len() <= self.data.bytes.len() * 3 / 4 {
            self.saved = self.data.bytes.len() - packed.len();
            self.data.bytes = packed.into_boxed_slice();
        }
    }

    pub(super) fn view(&self) -> Cow<'_, Pages> {
        if self.saved == 0 {
            return Cow::Borrowed(&self.data);
        }
        // Only our own in-memory blocks reach this path. Neither checkpoint
        // contents nor game bytes are interpreted as compressed input here.
        let size = self.data.bytes.len() + self.saved;
        let bytes = lz4_flex::block::decompress(&self.data.bytes, size)
            .expect("block just compressed in memory");
        debug_assert_eq!(bytes.len(), size);
        Cow::Owned(Pages {
            nonzero: self.data.nonzero,
            bytes: bytes.into_boxed_slice(),
        })
    }

    pub(super) fn writable(&mut self) -> &mut Pages {
        if self.saved > 0 {
            self.data = self.view().into_owned();
            self.saved = 0;
        }
        self.tried = false;
        &mut self.data
    }
}

#[cfg(test)]
#[test]
fn cold_chunks_can_change_and_disappear_without_losing_zero_pages() {
    let mut live = LivePages::default();
    let mut page = [4; PAGE];
    live.writable().update(0xffff, 0x81, |_| &page);
    live.quiet();
    assert!(live.saved() > 0);
    assert_eq!(live.view().page(1), ZERO);
    assert_eq!(live.view().page(7), page);
    let before = live.len();
    live.quiet();
    assert_eq!(live.len(), before);
    page[14] = 12;
    live.writable().update(0x7f, 1, |_| &page);
    assert_eq!(live.saved(), 0);
    assert_eq!(live.view().page(7), ZERO);
    assert_eq!(live.view().page(0), page);
    live.quiet();
    live.writable().update(0, 0, |_| &ZERO);
    assert_eq!(live.len(), 0);
    assert_eq!(live.saved(), 0);
}

impl Pages {
    pub(super) fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// A common case for populated, quiet heaps. Compare a whole dense
    /// chunk once without locating each of the sixteen pages.
    pub(super) fn matches_dense(&self, new: &[u8]) -> bool {
        self.nonzero == u16::MAX && &*self.bytes == new
    }

    /// Checkpoints pack only readable pages, including readable zeros.
    pub(super) fn from_checkpoint(valid: u16, bytes: &[u8]) -> Self {
        let mut pages = Self::default();
        pages.update(valid, valid, |i| {
            let offset = (valid & ((1u16 << i) - 1)).count_ones() as usize * PAGE;
            &bytes[offset..offset + PAGE]
        });
        pages
    }

    /// Contiguous views need temporary storage only for partially filled chunks.
    pub(super) fn contiguous(&self) -> Cow<'_, [u8]> {
        static EMPTY: [u8; CHUNK] = [0; CHUNK];
        match self.nonzero {
            0 => Cow::Borrowed(&EMPTY),
            u16::MAX => Cow::Borrowed(&self.bytes),
            mask => {
                let mut bytes = vec![0; CHUNK];
                for p in indices(mask) {
                    bytes[p * PAGE..(p + 1) * PAGE].copy_from_slice(self.page(p));
                }
                Cow::Owned(bytes)
            }
        }
    }

    fn offset(&self, page: usize) -> usize {
        let earlier = (1u16 << page) - 1;
        (self.nonzero & earlier).count_ones() as usize * PAGE
    }

    pub(super) fn page(&self, page: usize) -> &[u8] {
        if self.nonzero & (1 << page) == 0 {
            return &ZERO;
        }
        let start = self.offset(page);
        &self.bytes[start..start + PAGE]
    }

    /// Replace the changed pages once per chunk. Quiet chunks allocate nothing
    /// during a sweep. Repack only if the set of nonzero pages changes.
    pub(super) fn update<'a>(&mut self, valid: u16, dirty: u16, new: impl Fn(usize) -> &'a [u8]) {
        let mut next = self.nonzero & valid & !dirty;
        if dirty == 0 && next == self.nonzero {
            return;
        }
        for i in indices(dirty & valid) {
            if new(i) != ZERO {
                next |= 1 << i;
            }
        }
        if next == self.nonzero {
            for i in indices(dirty & next) {
                let start = self.offset(i);
                self.bytes[start..start + PAGE].copy_from_slice(new(i));
            }
        } else {
            let mut bytes = Vec::with_capacity(next.count_ones() as usize * PAGE);
            for i in indices(next) {
                bytes.extend_from_slice(if dirty & (1 << i) != 0 {
                    new(i)
                } else {
                    self.page(i)
                });
            }
            self.bytes = bytes.into_boxed_slice();
            self.nonzero = next;
        }
    }
}

pub(super) fn indices(mut bits: u16) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let page = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        Some(page)
    })
}

enum Location {
    Memory(Pages),
    File { at: u64, nonzero: u16 },
}

/// The fixed part of the program is read at startup and used at checkpoints.
/// The optional scratch file is private to the recording and removed on close.
#[derive(Default)]
pub(super) struct Fixed {
    chunks: BTreeMap<u64, (u16, Location)>,
    scratch: Option<Mutex<File>>,
    pub(super) disk_bytes: u64,
    pub(super) fallback: bool,
}

impl Fixed {
    pub(super) fn offload(&mut self, folder: &std::path::Path) -> io::Result<()> {
        if !self.is_empty() {
            return Err(io::Error::other("enable offloading before recording"));
        }
        self.scratch = Some(Mutex::new(tempfile::tempfile_in(folder)?));
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &u64> {
        self.chunks.keys()
    }

    pub(super) fn resident_bytes(&self) -> u64 {
        self.chunks
            .values()
            .map(|(_, chunk)| match chunk {
                Location::Memory(pages) => pages.len(),
                Location::File { .. } => 0,
            })
            .sum()
    }

    pub(super) fn insert(&mut self, at: u64, valid: u16, bytes: &[u8]) {
        let mut pages = Pages::default();
        pages.update(valid, valid, |p| &bytes[p * PAGE..(p + 1) * PAGE]);
        if let Some(file) = &mut self.scratch {
            if !self.fallback && pages.len() != 0 {
                let file = file
                    .get_mut()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if file.write_all(&pages.bytes).is_ok() {
                    let entry = Location::File {
                        at: self.disk_bytes,
                        nonzero: pages.nonzero,
                    };
                    self.disk_bytes += pages.len();
                    self.chunks.insert(at, (valid, entry));
                    return;
                }
                // Keep already saved chunks readable. Don't advance past a partial write.
                self.fallback = true;
            }
        }
        self.chunks.insert(at, (valid, Location::Memory(pages)));
    }

    pub(super) fn get(&self, at: u64) -> io::Result<Option<(u16, Cow<'_, Pages>)>> {
        let Some((valid, chunk)) = self.chunks.get(&at) else {
            return Ok(None);
        };
        let pages = match chunk {
            Location::Memory(pages) => Cow::Borrowed(pages),
            Location::File { at, nonzero } => {
                let mut bytes = vec![0; nonzero.count_ones() as usize * PAGE];
                let mut file = self
                    .scratch
                    .as_ref()
                    .expect("open scratch file")
                    .lock()
                    .map_err(|_| io::Error::other("scratch file unavailable"))?;
                file.seek(SeekFrom::Start(*at))?;
                file.read_exact(&mut bytes)?;
                Cow::Owned(Pages {
                    nonzero: *nonzero,
                    bytes: bytes.into_boxed_slice(),
                })
            }
        };
        Ok(Some((*valid, pages)))
    }
}
