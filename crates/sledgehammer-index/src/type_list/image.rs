//! The program as it stands in memory before it runs: its bytes, its pointers and its texts.

use sledgehammer_scan::pe::PeImage;

/// Longest text that counts as a name.
const LONGEST_NAME: usize = 80;
const PAGE: u32 = 12;
const CODE: u8 = 2;
const DATA: u8 = 1;

/// One text in the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Text<'a> {
    bytes: &'a [u8],
    wide: bool,
}

impl Text<'_> {
    pub fn to_text(self) -> String {
        let step = if self.wide { 2 } else { 1 };
        self.bytes
            .iter()
            .step_by(step)
            .map(|&b| char::from(b))
            .collect()
    }

    /// Two bytes for each letter.
    pub fn is_wide(self) -> bool {
        self.wide
    }

    /// No blank in it, as a name of code or data has none.
    pub fn one_word(self) -> bool {
        !self.bytes.contains(&b' ')
    }
}

/// A set of addresses.
pub(super) struct Places(Vec<u64>);

impl Places {
    pub fn new(size: usize) -> Self {
        Places(vec![0; size / 64 + 1])
    }

    pub fn insert(&mut self, at: u32) {
        if let Some(word) = self.0.get_mut(at as usize / 64) {
            *word |= 1 << (at % 64);
        }
    }

    pub fn holds(&self, at: u32) -> bool {
        self.0
            .get(at as usize / 64)
            .is_some_and(|word| word >> (at % 64) & 1 != 0)
    }
}

pub(super) struct Image {
    bytes: Vec<u8>,
    base: u64,
    /// What each page holds.
    pages: Vec<u8>,
    /// `(place, target)` of every pointer in data, by place.
    pub pointers: Vec<(u32, u32)>,
    /// `(target, place)`, by target.
    back: Vec<(u32, u32)>,
    /// Places in data that lead to a name.
    names: Places,
    /// Addresses that data or code points at.
    pub pointed: Places,
}

impl Image {
    pub fn new(image: &PeImage<'_>) -> Self {
        let end = |s: &sledgehammer_scan::pe::PeSection| {
            s.virtual_address
                .saturating_add(s.virtual_size.max(s.raw_size)) as usize
        };
        let size = image.sections().iter().map(end).max().unwrap_or(0);
        // Damaged headers can claim anything; the bytes of the file bound what is worth holding.
        let held: usize = image.sections().iter().map(|s| s.raw_size as usize).sum();
        let size = if size > held.saturating_mul(64).max(1 << 28) {
            0
        } else {
            size
        };
        let mut this = Image {
            bytes: vec![0; size],
            base: image.image_base(),
            pages: vec![0; (size >> PAGE) + 1],
            pointers: Vec::new(),
            back: Vec::new(),
            names: Places::new(size),
            pointed: Places::new(size),
        };
        for section in image.sections() {
            let bytes = image.section_bytes(section).unwrap_or_default();
            let from = section.virtual_address as usize;
            let Some(room) = this.bytes.get_mut(from..) else {
                continue;
            };
            let n = bytes.len().min(room.len());
            room[..n].copy_from_slice(&bytes[..n]);
            let what = if section.is_executable() { CODE } else { DATA };
            let last = (end(section) >> PAGE).min(this.pages.len() - 1);
            for page in &mut this.pages[from >> PAGE..=last.max(from >> PAGE)] {
                *page = what;
            }
        }
        for section in image.sections().iter().filter(|s| !s.is_executable()) {
            let to = section.virtual_address.saturating_add(section.raw_size);
            for at in (section.virtual_address..to).step_by(8) {
                if let Some(target) = this.pointer(at) {
                    this.pointers.push((at, target));
                }
            }
        }
        this.pointers.sort_unstable();
        this.back = this.pointers.iter().map(|&(at, to)| (to, at)).collect();
        this.back.sort_unstable();
        for &(at, to) in &this.pointers {
            this.pointed.insert(to);
            if this.is_data(to) && this.text(to).is_some() {
                this.names.insert(at);
            }
        }
        for section in image.sections().iter().filter(|s| s.is_executable()) {
            this.taken_up(section.virtual_address, image.section_bytes(section));
        }
        this
    }

    /// Notes the addresses that `lea` instructions take up. Found by their bytes, so a few of
    /// them are none; they only decide where one list ends and the next one starts.
    fn taken_up(&mut self, from: u32, code: Option<&[u8]>) {
        for (n, w) in code.unwrap_or_default().windows(7).enumerate() {
            if w[0] & 0xFB == 0x48 && w[1] == 0x8D && w[2] & 0xC7 == 0x05 {
                let distance = i32::from_le_bytes([w[3], w[4], w[5], w[6]]);
                let next = i64::from(from) + n as i64 + 7;
                if let Ok(target) = u32::try_from(next + i64::from(distance)) {
                    self.pointed.insert(target);
                }
            }
        }
    }

    pub fn size(&self) -> usize {
        self.bytes.len()
    }

    fn page(&self, at: u32) -> u8 {
        self.pages.get(at as usize >> PAGE).copied().unwrap_or(0)
    }

    /// Every stretch of data with its address.
    pub fn data(&self) -> impl Iterator<Item = (u32, &[u8])> {
        let pages = self.pages.chunk_by(|a, b| a == b);
        let starts = pages.scan(0, |at: &mut usize, pages| {
            let from = *at;
            *at += pages.len();
            Some((from, *at, pages[0]))
        });
        starts.filter(|run| run.2 == DATA).map(|(from, to, _)| {
            let to = (to << PAGE).min(self.bytes.len());
            ((from << PAGE) as u32, &self.bytes[from << PAGE..to])
        })
    }

    pub fn is_data(&self, at: u32) -> bool {
        self.page(at) == DATA
    }

    pub fn is_code(&self, at: u32) -> bool {
        self.page(at) == CODE
    }

    /// `width` bytes as a number; 0 outside the program.
    pub fn number(&self, at: u32, width: u8) -> u32 {
        let at = at as usize;
        let bytes = self.bytes.get(at..at + usize::from(width)).unwrap_or(&[]);
        bytes.iter().rev().fold(0, |n, &b| n << 8 | u32::from(b))
    }

    /// Where the pointer in data at `at` leads to.
    pub fn pointer(&self, at: u32) -> Option<u32> {
        if !at.is_multiple_of(8) || !self.is_data(at) {
            return None;
        }
        let at = at as usize;
        let value = u64::from_le_bytes(self.bytes.get(at..at + 8)?.try_into().ok()?);
        let target = value.checked_sub(self.base)?;
        (target != 0 && target < self.bytes.len() as u64).then_some(target as u32)
    }

    /// The places in data that lead to `target`.
    pub fn pointing(&self, target: u32) -> impl Iterator<Item = u32> + '_ {
        let from = self.back.partition_point(|b| b.0 < target);
        self.back[from..]
            .iter()
            .take_while(move |b| b.0 == target)
            .map(|b| b.1)
    }

    /// The pointer at `at` leads to a name.
    pub fn leads_to_name(&self, at: u32) -> bool {
        self.names.holds(at)
    }

    /// The name that the pointer at `at` leads to.
    pub fn name(&self, at: u32) -> Option<Text<'_>> {
        if !self.leads_to_name(at) {
            return None;
        }
        self.text(self.pointer(at)?)
    }

    /// The text at `at`, when it can be a name: letters, digits and a few signs, in one or two
    /// bytes each.
    pub fn text(&self, at: u32) -> Option<Text<'_>> {
        let from = at as usize;
        let bytes = &self.bytes[from.min(self.bytes.len())..];
        let bytes = &bytes[..bytes.len().min(2 * LONGEST_NAME + 2)];
        let starts = bytes
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
        if !starts || bytes.len() < 4 {
            return None;
        }
        let wide = bytes[1] == 0 && bytes[2] != 0 && bytes[3] == 0;
        let step = if wide { 2 } else { 1 };
        let letters = bytes.iter().step_by(step).take_while(|b| **b != 0);
        let mut n = 0;
        for &letter in letters {
            if n == LONGEST_NAME || !in_name(letter) {
                return None;
            }
            n += 1;
        }
        if wide && bytes.iter().skip(1).step_by(2).take(n + 1).any(|b| *b != 0) {
            return None;
        }
        let ends = bytes.get(n * step).is_some_and(|b| *b == 0);
        (n >= 2 && ends).then(|| Text {
            bytes: &bytes[..n * step],
            wide,
        })
    }

    /// Bytes of code or data from `at` on.
    pub fn from(&self, at: u32, count: usize) -> &[u8] {
        let from = (at as usize).min(self.bytes.len());
        &self.bytes[from..(from + count).min(self.bytes.len())]
    }
}

fn in_name(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b':' | b'.' | b'<' | b'>' | b'[' | b']' | b'-' | b' '
        )
}
