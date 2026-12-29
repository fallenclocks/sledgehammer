//! Many small pictures on one sheet, each with its time.
//!
//! An hour of play has more than a thousand pictures. To see where something happened, a person
//! or an assistant looks at the sheets first, and then opens the few pictures that matter.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::frame::Frame;

/// Folder of the sheets.
pub const SHEETS_DIR: &str = "sheets";
/// Pictures beside each other, and rows.
pub const GRID: [u32; 2] = [5, 4];
/// Width and height of a small picture.
const TILE: [u32; 2] = [320, 200];
/// How large a point of a digit is.
const DOT: u32 = 3;
/// The digits and a colon, 3 by 5 points each, a row in each three bits.
const DIGITS: [u16; 11] = [
    0b111_101_101_101_111,
    0b010_110_010_010_111,
    0b111_001_111_100_111,
    0b111_001_111_001_111,
    0b101_101_111_001_001,
    0b111_100_111_001_111,
    0b111_100_111_101_111,
    0b111_001_001_010_010,
    0b111_101_111_101_111,
    0b111_101_111_001_111,
    0b000_010_000_010_000,
];

/// One line of `sheets.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sheet {
    /// The file, from the folder of the session.
    pub file: String,
    /// The pictures on it from left to right and row by row: the time and the file of each.
    pub pictures: Vec<(u32, String)>,
}

/// Collects pictures until a sheet is full.
pub struct Sheets {
    folder: PathBuf,
    rgb: Vec<u8>,
    pictures: Vec<(u32, String)>,
    count: u32,
}

impl Sheets {
    /// Sheets go into the folder of the session.
    #[must_use]
    pub fn new(folder: &Path) -> Self {
        Self {
            folder: folder.to_owned(),
            rgb: Vec::new(),
            pictures: Vec::new(),
            count: 0,
        }
    }

    /// Adds a picture that was taken at `t_ms` and is in `file`.
    ///
    /// # Errors
    /// When a full sheet cannot be written.
    pub fn add(&mut self, frame: &Frame, t_ms: u32, file: &str) -> Result<(), String> {
        let width = GRID[0] * TILE[0];
        self.rgb
            .resize((width * GRID[1] * TILE[1] * 3) as usize, 24);
        let small = frame.resize_fit(TILE[0]);
        let n = self.pictures.len() as u32;
        let (left, top) = (n % GRID[0] * TILE[0], n / GRID[0] * TILE[1]);
        let across = small.width().min(TILE[0]);
        for y in 0..small.height().min(TILE[1]) {
            let from = (y * small.width() * 3) as usize;
            let to = (((top + y) * width + left) * 3) as usize;
            let len = (across * 3) as usize;
            self.rgb[to..to + len].copy_from_slice(&small.rgb()[from..from + len]);
        }
        self.write_time(left, top, t_ms / 1000);
        self.pictures.push((t_ms, file.into()));
        if self.pictures.len() as u32 == GRID[0] * GRID[1] {
            self.finish()?;
        }
        Ok(())
    }

    /// Minutes and seconds in white on black, in the corner.
    fn write_time(&mut self, left: u32, top: u32, seconds: u32) {
        let text = format!("{:02}:{:02}", seconds / 60, seconds % 60);
        let width = GRID[0] * TILE[0];
        let mut set = |x: u32, y: u32, value: u8| {
            let at = (((top + y) * width + left + x) * 3) as usize;
            self.rgb[at..at + 3].fill(value);
        };
        for y in 0..7 * DOT {
            for x in 0..(text.len() as u32 * 4 + 1) * DOT {
                set(x, y, 0);
            }
        }
        for (i, c) in text.chars().enumerate() {
            let dots = DIGITS[c.to_digit(10).unwrap_or(10) as usize];
            for dot in (0..15).filter(|d| dots >> (14 - d) & 1 == 1) {
                let (x, y) = (dot % 3 + 1 + i as u32 * 4, dot / 3 + 1);
                for (dx, dy) in (0..DOT * DOT).map(|n| (n % DOT, n / DOT)) {
                    set(x * DOT + dx, y * DOT + dy, 255);
                }
            }
        }
    }

    /// Writes the sheet that is not full yet.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn finish(&mut self) -> Result<(), String> {
        if self.pictures.is_empty() {
            return Ok(());
        }
        let size = [GRID[0] * TILE[0], GRID[1] * TILE[1]];
        let frame = Frame::new(size[0], size[1], std::mem::take(&mut self.rgb))
            .ok_or("the sheet has an impossible size")?;
        self.count += 1;
        let sheet = Sheet {
            file: format!("{SHEETS_DIR}/{:04}.jpg", self.count),
            pictures: std::mem::take(&mut self.pictures),
        };
        let mut line = serde_json::to_string(&sheet).map_err(|e| e.to_string())?;
        line.push('\n');
        let written = std::fs::create_dir_all(self.folder.join(SHEETS_DIR))
            .and_then(|()| std::fs::write(self.folder.join(&sheet.file), frame.to_jpeg(80)))
            .and_then(|()| {
                let file = self.folder.join("sheets.jsonl");
                let mut file =
                    (std::fs::OpenOptions::new().create(true).append(true)).open(file)?;
                file.write_all(line.as_bytes())
            });
        written.map_err(|e| format!("{}: {e}", sheet.file))
    }
}

#[cfg(test)]
mod tests {
    use super::{Frame, Sheet, Sheets, DOT, GRID, TILE};

    #[test]
    fn a_full_sheet_is_written_and_the_rest_at_the_end() {
        let folder = std::env::temp_dir().join(format!("sheets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let mut sheets = Sheets::new(&folder);
        let frame = Frame::new(640, 480, vec![200; 640 * 480 * 3]).unwrap();
        for i in 0..GRID[0] * GRID[1] + 1 {
            sheets.add(&frame, i * 61_000, "frames/a.jpg").unwrap();
        }
        sheets.finish().unwrap();
        let lines = std::fs::read_to_string(folder.join("sheets.jsonl")).unwrap();
        let all: Vec<Sheet> = lines
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].pictures.len(), 20);
        assert_eq!(all[1].pictures, [(20 * 61_000, "frames/a.jpg".to_owned())]);
        let jpeg = std::fs::read(folder.join(&all[0].file)).unwrap();
        let mut decoder = jpeg_decoder::Decoder::new(jpeg.as_slice());
        let pixels = decoder.decode().unwrap();
        let width = u32::from(decoder.info().unwrap().width);
        assert_eq!(width, GRID[0] * TILE[0]);
        // The first digit is 0: white at its corner, black in its middle.
        let at = |x: u32, y: u32| pixels[((y * width + x) * 3) as usize];
        assert!(at(DOT + 1, DOT + 1) > 180);
        assert!(at(2 * DOT + 1, 3 * DOT + 1) < 80);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
