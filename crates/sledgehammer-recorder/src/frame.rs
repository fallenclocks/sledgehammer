//! A picture of the game window, once it is plain pixels: is it blank, does it look
//! like the one before, and the JPEG file an AI model is shown. No OS calls; the
//! capture itself is Windows-only and lives in `capture`.
//!
//! The JPEG writer is a small baseline encoder (8-bit YCbCr, colour kept at full
//! resolution so small coloured interface text stays readable) written from ITU-T
//! T.81. Its quantisation and Huffman tables are those of Annex K of that standard.

/// Largest side of a frame.
pub const MAX_SIDE: u32 = 8192;
/// Width of the grayscale change-gating thumbnail (`FrameGate`).
pub const THUMB_W: u32 = 96;
/// Height of the grayscale change-gating thumbnail (`FrameGate`).
pub const THUMB_H: u32 = 60;
/// Maximum normalized coordinate for [`Frame::crop_norm`] (`0..=1000` permille).
pub const CROP_NORM_MAX: u16 = 1000;

/// Compact `96x60` grayscale thumbnail for cheap frame-to-frame change detection and
/// loading-screen settle gating (`FrameGate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thumbnail {
    luma: [u8; (THUMB_W * THUMB_H) as usize],
}

impl Thumbnail {
    /// Mean absolute luma difference (`0.0..=255.0`) against `other`.
    #[must_use]
    pub fn diff_score(&self, other: &Self) -> f64 {
        let sum: u64 = self
            .luma
            .iter()
            .zip(other.luma.iter())
            .map(|(&a, &b)| u64::from(a.abs_diff(b)))
            .sum();
        #[allow(clippy::cast_precision_loss)]
        {
            sum as f64 / self.luma.len() as f64
        }
    }

    /// How many of the `96x60` cells differ from `other` by more than `tolerance`.
    #[must_use]
    pub fn cells_over(&self, other: &Self, tolerance: u8) -> usize {
        self.luma
            .iter()
            .zip(&other.luma)
            .filter(|(a, b)| a.abs_diff(**b) > tolerance)
            .count()
    }

    /// `true` when every cell has almost the same brightness: a black or fading screen.
    #[must_use]
    pub fn is_flat(&self) -> bool {
        let lo = self.luma.iter().min().copied().unwrap_or(0);
        let hi = self.luma.iter().max().copied().unwrap_or(0);
        hi - lo < 16
    }

    /// The cells as lowercase hex, row by row, as the live link carries them.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;
        self.luma
            .iter()
            .fold(String::with_capacity(self.luma.len() * 2), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }

    /// Reads what [`Thumbnail::to_hex`] wrote. `None` for anything else.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let mut luma = [0u8; (THUMB_W * THUMB_H) as usize];
        if text.len() != luma.len() * 2 {
            return None;
        }
        let digit = |b: u8| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        for (cell, pair) in luma.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            *cell = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Some(Self { luma })
    }

    /// Normalized `[0.0, 1.0]` mean absolute luma difference against `other`.
    #[must_use]
    pub fn diff_ratio(&self, other: &Self) -> f64 {
        self.diff_score(other) / 255.0
    }
}

/// Validates a normalized `[x, y, w, h]` crop rectangle (`0..=1000` permille of the frame).
///
/// # Errors
/// Returns a plain-English description if the rectangle is empty or extends past `1000`.
pub fn validate_crop_norm(crop: [u16; 4]) -> Result<[u16; 4], String> {
    let [x, y, w, h] = crop;
    if w == 0 || h == 0 {
        return Err("crop width and height must each be at least 1 (in 0..=1000 permille)".into());
    }
    if u32::from(x) + u32::from(w) > u32::from(CROP_NORM_MAX)
        || u32::from(y) + u32::from(h) > u32::from(CROP_NORM_MAX)
    {
        return Err(format!(
            "crop [{x}, {y}, {w}, {h}] extends outside 0..={CROP_NORM_MAX}"
        ));
    }
    Ok(crop)
}

/// Pixels of the game window: 8-bit RGB, rows from the top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    width: u32,
    height: u32,
    rgb: Vec<u8>,
}

impl Frame {
    /// A frame from RGB bytes (three per pixel, rows from the top). `None` when the
    /// size is zero, larger than [`MAX_SIDE`] or does not match the bytes.
    #[must_use]
    pub fn new(width: u32, height: u32, rgb: Vec<u8>) -> Option<Self> {
        let ok = (1..=MAX_SIDE).contains(&width)
            && (1..=MAX_SIDE).contains(&height)
            && rgb.len() == width as usize * height as usize * 3;
        ok.then_some(Self { width, height, rgb })
    }

    /// A frame from the BGRA bytes a Windows bitmap holds (four per pixel, rows from the
    /// top; the fourth byte is ignored).
    #[must_use]
    pub fn from_bgra(width: u32, height: u32, bgra: &[u8]) -> Option<Self> {
        if bgra.len() != width as usize * height as usize * 4 {
            return None;
        }
        let mut rgb = Vec::with_capacity(bgra.len() / 4 * 3);
        for px in bgra.as_chunks::<4>().0 {
            rgb.extend_from_slice(&[px[2], px[1], px[0]]);
        }
        Self::new(width, height, rgb)
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The RGB bytes.
    #[must_use]
    pub fn rgb(&self) -> &[u8] {
        &self.rgb
    }

    fn pixel(&self, x: u32, y: u32) -> [u8; 3] {
        let i = (y as usize * self.width as usize + x as usize) * 3;
        [self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]]
    }

    fn luma(&self, x: u32, y: u32) -> u32 {
        let [r, g, b] = self.pixel(x, y);
        (77 * u32::from(r) + 150 * u32::from(g) + 29 * u32::from(b)) >> 8
    }

    /// `true` when the frame is one flat colour (a black window, a capture that got
    /// nothing): the brightness of a grid of sample points stays within a few steps.
    #[must_use]
    pub fn is_blank(&self) -> bool {
        let (mut lo, mut hi) = (u32::MAX, 0u32);
        let step_x = (self.width / 64).max(1);
        let step_y = (self.height / 64).max(1);
        let mut y = 0;
        while y < self.height {
            let mut x = 0;
            while x < self.width {
                let l = self.luma(x, y);
                lo = lo.min(l);
                hi = hi.max(l);
                x += step_x;
            }
            y += step_y;
        }
        hi - lo <= 8
    }

    /// A 64-bit fingerprint of the layout of the picture (a difference hash: the
    /// brightness of 9 by 8 cells, each compared with its right neighbour). Two frames
    /// of the same screen differ in a few bits, two different screens in about half.
    /// Compare with [`distance`].
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        const COLS: u32 = 9;
        const ROWS: u32 = 8;
        let mut cells = [0u64; (COLS * ROWS) as usize];
        for row in 0..ROWS {
            let y0 = row * self.height / ROWS;
            let y1 = ((row + 1) * self.height / ROWS)
                .max(y0 + 1)
                .min(self.height);
            for col in 0..COLS {
                let x0 = col * self.width / COLS;
                let x1 = ((col + 1) * self.width / COLS).max(x0 + 1).min(self.width);
                let (mut sum, mut n) = (0u64, 0u64);
                for y in y0.min(self.height - 1)..y1 {
                    for x in x0.min(self.width - 1)..x1 {
                        sum += u64::from(self.luma(x, y));
                        n += 1;
                    }
                }
                cells[(row * COLS + col) as usize] = sum / n.max(1);
            }
        }
        let mut bits = 0u64;
        for row in 0..ROWS {
            for col in 0..COLS - 1 {
                let i = (row * COLS + col) as usize;
                bits = (bits << 1) | u64::from(cells[i] > cells[i + 1]);
            }
        }
        bits
    }

    /// The frame as a baseline JPEG file. `quality` is 1 to 100 (85 keeps small text
    /// readable).
    #[must_use]
    pub fn to_jpeg(&self, quality: u8) -> Vec<u8> {
        jpeg::encode(self, quality)
    }

    /// Extracts a sub-rectangle given in normalized `[x, y, w, h]` permille (`0..=1000`)
    /// at full native pixel resolution (useful for zooming into small HUD counters).
    #[must_use]
    pub fn crop_norm(&self, crop: [u16; 4]) -> Option<Self> {
        let [nx, ny, nw, nh] = validate_crop_norm(crop).ok()?;
        let x0 = ((u64::from(nx) * u64::from(self.width)) / u64::from(CROP_NORM_MAX))
            .min(u64::from(self.width.saturating_sub(1))) as u32;
        let y0 = ((u64::from(ny) * u64::from(self.height)) / u64::from(CROP_NORM_MAX))
            .min(u64::from(self.height.saturating_sub(1))) as u32;
        let x1 = (((u64::from(nx) + u64::from(nw)) * u64::from(self.width)
            + u64::from(CROP_NORM_MAX) / 2)
            / u64::from(CROP_NORM_MAX))
        .clamp(u64::from(x0) + 1, u64::from(self.width)) as u32;
        let y1 = (((u64::from(ny) + u64::from(nh)) * u64::from(self.height)
            + u64::from(CROP_NORM_MAX) / 2)
            / u64::from(CROP_NORM_MAX))
        .clamp(u64::from(y0) + 1, u64::from(self.height)) as u32;
        let cw = x1 - x0;
        let ch = y1 - y0;
        let mut rgb = Vec::with_capacity(cw as usize * ch as usize * 3);
        for y in y0..y1 {
            let row_start = (y as usize * self.width as usize + x0 as usize) * 3;
            let row_end = row_start + cw as usize * 3;
            rgb.extend_from_slice(&self.rgb[row_start..row_end]);
        }
        Self::new(cw, ch, rgb)
    }

    /// Downscales the frame (box-averaged, aspect preserved, never upscaled) so its longer
    /// side is at most `max_side`.
    #[must_use]
    pub fn resize_fit(&self, max_side: u32) -> Self {
        let max = u64::from(max_side.max(1));
        let long = u64::from(self.width.max(self.height));
        if long <= max {
            return self.clone();
        }
        let tw = ((u64::from(self.width) * max + long / 2) / long).max(1) as u32;
        let th = ((u64::from(self.height) * max + long / 2) / long).max(1) as u32;
        let mut out = Vec::with_capacity(tw as usize * th as usize * 3);
        for ty in 0..th {
            let y0 = (u64::from(ty) * u64::from(self.height) / u64::from(th)) as u32;
            let y1 = ((u64::from(ty + 1) * u64::from(self.height) / u64::from(th)) as u32)
                .max(y0 + 1)
                .min(self.height);
            for tx in 0..tw {
                let x0 = (u64::from(tx) * u64::from(self.width) / u64::from(tw)) as u32;
                let x1 = ((u64::from(tx + 1) * u64::from(self.width) / u64::from(tw)) as u32)
                    .max(x0 + 1)
                    .min(self.width);
                let (mut r, mut g, mut b, mut n) = (0u64, 0u64, 0u64, 0u64);
                for y in y0..y1 {
                    let row = y as usize * self.width as usize;
                    for x in x0..x1 {
                        let i = (row + x as usize) * 3;
                        r += u64::from(self.rgb[i]);
                        g += u64::from(self.rgb[i + 1]);
                        b += u64::from(self.rgb[i + 2]);
                        n += 1;
                    }
                }
                let n = n.max(1);
                out.push(((r + n / 2) / n) as u8);
                out.push(((g + n / 2) / n) as u8);
                out.push(((b + n / 2) / n) as u8);
            }
        }
        Self {
            width: tw,
            height: th,
            rgb: out,
        }
    }

    /// Computes a compact `96x60` area-averaged grayscale thumbnail for fast change gating.
    #[must_use]
    pub fn thumbnail(&self) -> Thumbnail {
        let mut luma = [0u8; (THUMB_W * THUMB_H) as usize];
        for row in 0..THUMB_H {
            let y0 = (u64::from(row) * u64::from(self.height) / u64::from(THUMB_H)) as u32;
            let y1 = ((u64::from(row + 1) * u64::from(self.height) / u64::from(THUMB_H)) as u32)
                .max(y0 + 1)
                .min(self.height);
            for col in 0..THUMB_W {
                let x0 = (u64::from(col) * u64::from(self.width) / u64::from(THUMB_W)) as u32;
                let x1 = ((u64::from(col + 1) * u64::from(self.width) / u64::from(THUMB_W)) as u32)
                    .max(x0 + 1)
                    .min(self.width);
                let (mut sum, mut n) = (0u64, 0u64);
                for y in y0.min(self.height - 1)..y1 {
                    for x in x0.min(self.width - 1)..x1 {
                        sum += u64::from(self.luma(x, y));
                        n += 1;
                    }
                }
                luma[(row * THUMB_W + col) as usize] = (sum / n.max(1)).min(255) as u8;
            }
        }
        Thumbnail { luma }
    }

    /// How many points have clearly another colour in `other`. All of them when its size is
    /// another one.
    #[must_use]
    pub fn differs(&self, other: &Self) -> usize {
        self.differences_up_to(other, usize::MAX)
    }

    /// Stop comparing as soon as the requested number of changed pixels is reached.
    #[must_use]
    pub fn differences_up_to(&self, other: &Self, limit: usize) -> usize {
        if (self.width, self.height) != (other.width, other.height) {
            return (self.rgb.len() / 3).min(limit);
        }
        let far = |(a, b): &(&[u8; 3], &[u8; 3])| (0..3).any(|i| a[i].abs_diff(b[i]) > 48);
        let (a, b) = (self.rgb.as_chunks::<3>().0, other.rgb.as_chunks::<3>().0);
        a.iter().zip(b).filter(far).take(limit).count()
    }

    /// Mean absolute grayscale thumbnail difference (`0.0..=255.0`) against `other`.
    #[must_use]
    pub fn diff_score(&self, other: &Self) -> f64 {
        self.thumbnail().diff_score(&other.thumbnail())
    }

    /// Estimates the horizontal fill ratio (`0.0..=1.0`) of a cropped HUD meter/bar
    /// (such as an unlabeled Health, Stamina, or Mana bar) by comparing each column's
    /// peak brightness + colour saturation energy against the dynamic range across all
    /// columns. Returns `0.0` for flat/empty frames and `1.0` for uniformly bright full bars.
    #[must_use]
    pub fn bar_fill_ratio(&self) -> f64 {
        if self.width == 0 || self.height == 0 {
            return 0.0;
        }
        // Sample the middle 60% vertically to ignore top/bottom bar borders.
        let y0 = (self.height / 5).min(self.height.saturating_sub(1));
        let y1 = (self.height - self.height / 5).max(y0 + 1).min(self.height);
        let rows = u64::from(y1 - y0).max(1);
        let mut col_energy = Vec::with_capacity(self.width as usize);
        let mut min_e = u64::MAX;
        let mut max_e = 0u64;
        for x in 0..self.width {
            let mut sum = 0u64;
            for y in y0..y1 {
                let [r, g, b] = self.pixel(x, y);
                let hi = r.max(g).max(b);
                let lo = r.min(g).min(b);
                let luma = (77 * u64::from(r) + 150 * u64::from(g) + 29 * u64::from(b)) >> 8;
                let chroma = u64::from(hi - lo);
                sum += luma + chroma;
            }
            let e = sum / rows;
            min_e = min_e.min(e);
            max_e = max_e.max(e);
            col_energy.push(e);
        }
        // A nearly uniform bar is either completely full (bright/saturated) or empty (dark).
        if max_e.saturating_sub(min_e) <= 24 {
            return if max_e >= 80 { 1.0 } else { 0.0 };
        }
        let mid = min_e + (max_e - min_e) / 2;
        let filled = col_energy.iter().filter(|&&e| e >= mid).count();
        #[allow(clippy::cast_precision_loss)]
        let ratio = filled as f64 / col_energy.len() as f64;
        (ratio * 1000.0).round() / 1000.0
    }

    /// Mean grayscale luma (`0.0..=255.0`) sampled across a stride grid of the frame.
    #[must_use]
    pub fn mean_luma(&self) -> f64 {
        if self.width == 0 || self.height == 0 {
            return 0.0;
        }
        let sx = (self.width / 64).max(1);
        let sy = (self.height / 64).max(1);
        let (mut sum, mut n) = (0u64, 0u64);
        let mut y = 0;
        while y < self.height {
            let mut x = 0;
            while x < self.width {
                sum += u64::from(self.luma(x, y));
                n += 1;
                x += sx;
            }
            y += sy;
        }
        #[allow(clippy::cast_precision_loss)]
        let avg = sum as f64 / n.max(1) as f64;
        (avg * 100.0).round() / 100.0
    }

    /// Estimates outer-border red damage-vignette intensity (`0.0..=1.0`) by sampling the
    /// outer 12% border ring of the frame and measuring mean red dominance
    /// `max(0, R - max(G, B)) / 255`. Detects combat hits cleanly even when an RPG hides
    /// numeric HP values.
    #[must_use]
    pub fn damage_flash_score(&self) -> f64 {
        if self.width < 8 || self.height < 8 {
            return 0.0;
        }
        let bw = (self.width * 12 / 100).max(1);
        let bh = (self.height * 12 / 100).max(1);
        let sx = (self.width / 80).max(1);
        let sy = (self.height / 45).max(1);
        let (mut sum, mut n) = (0u64, 0u64);
        let mut y = 0;
        while y < self.height {
            let in_vert_band = y < bh || y >= self.height - bh;
            let mut x = 0;
            while x < self.width {
                if in_vert_band || x < bw || x >= self.width - bw {
                    let [r, g, b] = self.pixel(x, y);
                    let excess = r.saturating_sub(g.max(b));
                    sum += u64::from(excess);
                    n += 1;
                }
                x += sx;
            }
            y += sy;
        }
        #[allow(clippy::cast_precision_loss)]
        let score = (sum as f64 / n.max(1) as f64) / 255.0;
        (score * 1000.0).round() / 1000.0
    }
}

/// How many of the 64 bits of two [`Frame::fingerprint`]s differ.
#[must_use]
pub const fn distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Standard base64 with padding.
#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

mod jpeg {
    use super::Frame;

    /// Zigzag position to row-major position in an 8 by 8 block.
    const ZIGZAG: [usize; 64] = [
        0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27,
        20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
        58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
    ];

    /// T.81 table K.1 (luminance), row-major.
    const Q_LUMA: [u8; 64] = [
        16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69,
        56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81,
        104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
    ];

    /// T.81 table K.2 (chrominance), row-major.
    const Q_CHROMA: [u8; 64] = [
        17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99,
        99, 47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    ];

    /// A Huffman table as T.81 writes it: how many codes of each length 1 to 16, then
    /// the symbols in code order.
    struct Spec {
        counts: [u8; 16],
        symbols: &'static [u8],
    }

    /// T.81 table K.3 (luminance DC).
    const DC_LUMA: Spec = Spec {
        counts: [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
        symbols: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    };

    /// T.81 table K.4 (chrominance DC).
    const DC_CHROMA: Spec = Spec {
        counts: [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
        symbols: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    };

    /// T.81 table K.5 (luminance AC).
    const AC_LUMA: Spec = Spec {
        counts: [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7D],
        symbols: &[
            0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51,
            0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1,
            0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16, 0x17, 0x18,
            0x19, 0x1A, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
            0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
            0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x92,
            0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
            0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
            0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8,
            0xD9, 0xDA, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2,
            0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA,
        ],
    };

    /// T.81 table K.6 (chrominance AC).
    const AC_CHROMA: Spec = Spec {
        counts: [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77],
        symbols: &[
            0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07,
            0x61, 0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09,
            0x23, 0x33, 0x52, 0xF0, 0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25,
            0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38,
            0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56,
            0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74,
            0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
            0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
            0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA,
            0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6,
            0xD7, 0xD8, 0xD9, 0xDA, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF2,
            0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA,
        ],
    };

    /// Code and length per symbol.
    struct Codes {
        code: [u16; 256],
        len: [u8; 256],
    }

    impl Codes {
        fn new(spec: &Spec) -> Self {
            let mut out = Self {
                code: [0; 256],
                len: [0; 256],
            };
            let (mut code, mut at) = (0u16, 0usize);
            for (i, &n) in spec.counts.iter().enumerate() {
                for _ in 0..n {
                    let symbol = usize::from(spec.symbols[at]);
                    out.code[symbol] = code;
                    out.len[symbol] = i as u8 + 1;
                    code += 1;
                    at += 1;
                }
                code <<= 1;
            }
            out
        }
    }

    /// The entropy-coded bits, with a zero byte stuffed after every `0xFF`.
    struct Bits {
        out: Vec<u8>,
        acc: u32,
        n: u32,
    }

    impl Bits {
        fn put(&mut self, value: u32, len: u32) {
            self.acc = (self.acc << len) | (value & ((1 << len) - 1));
            self.n += len;
            while self.n >= 8 {
                let byte = (self.acc >> (self.n - 8)) as u8;
                self.out.push(byte);
                if byte == 0xFF {
                    self.out.push(0);
                }
                self.n -= 8;
            }
        }

        fn symbol(&mut self, codes: &Codes, symbol: u8) {
            let i = usize::from(symbol);
            self.put(u32::from(codes.code[i]), u32::from(codes.len[i]));
        }

        fn finish(mut self) -> Vec<u8> {
            if self.n > 0 {
                // Pad the last byte with ones.
                let pad = 8 - self.n;
                self.put((1 << pad) - 1, pad);
            }
            self.out
        }
    }

    /// A value's size category and the bits that follow its Huffman code.
    fn magnitude(v: i32) -> (u32, u32) {
        let size = 32 - v.unsigned_abs().leading_zeros();
        let bits = if v < 0 {
            (v - 1) as u32 & ((1 << size) - 1)
        } else {
            v as u32
        };
        (size, bits)
    }

    fn quant(base: &[u8; 64], quality: u8) -> [u8; 64] {
        let q = u32::from(quality.clamp(1, 100));
        let scale = if q < 50 { 5000 / q } else { 200 - 2 * q };
        base.map(|b| ((u32::from(b) * scale + 50) / 100).clamp(1, 255) as u8)
    }

    /// The 8-point cosines of the transform: `cos[u][x] = c(u) / 2 * cos((2x + 1) u pi / 16)`.
    fn cosines() -> [[f32; 8]; 8] {
        let mut t = [[0f32; 8]; 8];
        for (u, row) in t.iter_mut().enumerate() {
            let c = if u == 0 {
                std::f32::consts::FRAC_1_SQRT_2
            } else {
                1.0
            };
            for (x, v) in row.iter_mut().enumerate() {
                *v = 0.5 * c * ((2 * x + 1) as f32 * u as f32 * std::f32::consts::PI / 16.0).cos();
            }
        }
        t
    }

    /// Forward transform of one block (samples already centred on zero), then
    /// quantisation; the result is in zigzag order.
    fn transform(block: &[f32; 64], cos: &[[f32; 8]; 8], q: &[u8; 64]) -> [i32; 64] {
        let mut rows = [0f32; 64];
        for y in 0..8 {
            for u in 0..8 {
                let mut sum = 0f32;
                for x in 0..8 {
                    sum += block[y * 8 + x] * cos[u][x];
                }
                rows[y * 8 + u] = sum;
            }
        }
        let mut out = [0i32; 64];
        for (k, &at) in ZIGZAG.iter().enumerate() {
            let (v, u) = (at / 8, at % 8);
            let mut sum = 0f32;
            for y in 0..8 {
                sum += rows[y * 8 + u] * cos[v][y];
            }
            out[k] = (sum / f32::from(q[at])).round() as i32;
        }
        out
    }

    fn block(bits: &mut Bits, coeffs: &[i32; 64], last_dc: &mut i32, dc: &Codes, ac: &Codes) {
        let (size, extra) = magnitude(coeffs[0] - *last_dc);
        *last_dc = coeffs[0];
        bits.symbol(dc, size as u8);
        bits.put(extra, size);
        let mut run = 0u32;
        for &c in &coeffs[1..] {
            if c == 0 {
                run += 1;
                continue;
            }
            while run > 15 {
                bits.symbol(ac, 0xF0);
                run -= 16;
            }
            let (size, extra) = magnitude(c);
            bits.symbol(ac, ((run << 4) | size) as u8);
            bits.put(extra, size);
            run = 0;
        }
        if run > 0 {
            bits.symbol(ac, 0x00);
        }
    }

    fn segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(&(body.len() as u16 + 2).to_be_bytes());
        out.extend_from_slice(body);
    }

    fn table_segment(out: &mut Vec<u8>, id: u8, spec: &Spec) {
        let mut body = vec![id];
        body.extend_from_slice(&spec.counts);
        body.extend_from_slice(spec.symbols);
        segment(out, 0xC4, &body);
    }

    pub(super) fn encode(frame: &Frame, quality: u8) -> Vec<u8> {
        let (w, h) = (frame.width, frame.height);
        let q_luma = quant(&Q_LUMA, quality);
        let q_chroma = quant(&Q_CHROMA, quality);

        let mut out = vec![0xFF, 0xD8];
        segment(
            &mut out,
            0xE0,
            &[b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0],
        );
        for (id, table) in [(0u8, &q_luma), (1, &q_chroma)] {
            let mut body = vec![id];
            body.extend(ZIGZAG.iter().map(|&at| table[at]));
            segment(&mut out, 0xDB, &body);
        }
        let mut frame_header = vec![8];
        frame_header.extend_from_slice(&(h as u16).to_be_bytes());
        frame_header.extend_from_slice(&(w as u16).to_be_bytes());
        // Three components at full size: Y with table 0, Cb and Cr with table 1.
        frame_header.extend_from_slice(&[3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]);
        segment(&mut out, 0xC0, &frame_header);
        table_segment(&mut out, 0x00, &DC_LUMA);
        table_segment(&mut out, 0x10, &AC_LUMA);
        table_segment(&mut out, 0x01, &DC_CHROMA);
        table_segment(&mut out, 0x11, &AC_CHROMA);
        segment(&mut out, 0xDA, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);

        let (dc_luma, ac_luma) = (Codes::new(&DC_LUMA), Codes::new(&AC_LUMA));
        let (dc_chroma, ac_chroma) = (Codes::new(&DC_CHROMA), Codes::new(&AC_CHROMA));
        let cos = cosines();
        let mut bits = Bits {
            out: Vec::with_capacity(w as usize * h as usize / 4),
            acc: 0,
            n: 0,
        };
        let (mut last_y, mut last_cb, mut last_cr) = (0i32, 0i32, 0i32);
        // One 8 by 8 block of each component at a time. Pixels past the right and
        // bottom edges repeat the edge.
        let mut y = [0f32; 64];
        let mut cb = [0f32; 64];
        let mut cr = [0f32; 64];
        let mut by = 0;
        while by < h {
            let mut bx = 0;
            while bx < w {
                for dy in 0..8u32 {
                    for dx in 0..8u32 {
                        let [r, g, b] = frame.pixel((bx + dx).min(w - 1), (by + dy).min(h - 1));
                        let (r, g, b) = (f32::from(r), f32::from(g), f32::from(b));
                        let i = (dy * 8 + dx) as usize;
                        y[i] = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
                        cb[i] = -0.168_736 * r - 0.331_264 * g + 0.5 * b;
                        cr[i] = 0.5 * r - 0.418_688 * g - 0.081_312 * b;
                    }
                }
                let c = transform(&y, &cos, &q_luma);
                block(&mut bits, &c, &mut last_y, &dc_luma, &ac_luma);
                let c = transform(&cb, &cos, &q_chroma);
                block(&mut bits, &c, &mut last_cb, &dc_chroma, &ac_chroma);
                let c = transform(&cr, &cos, &q_chroma);
                block(&mut bits, &c, &mut last_cr, &dc_chroma, &ac_chroma);
                bx += 8;
            }
            by += 8;
        }
        out.extend(bits.finish());
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test picture with smooth colour, a hard edge and some detail.
    fn picture(width: u32, height: u32) -> Frame {
        let mut rgb = Vec::with_capacity((width * height * 3) as usize);
        for y in 0..height {
            for x in 0..width {
                let r = (x * 255 / width.max(2).saturating_sub(1).max(1)) as u8;
                let g = (y * 255 / height.max(2).saturating_sub(1).max(1)) as u8;
                let b = if (x / 8 + y / 8) % 2 == 0 { 40 } else { 200 };
                rgb.extend_from_slice(&[r, g, b]);
            }
        }
        Frame::new(width, height, rgb).unwrap()
    }

    fn flat(width: u32, height: u32, colour: [u8; 3]) -> Frame {
        Frame::new(width, height, colour.repeat((width * height) as usize)).unwrap()
    }

    #[test]
    fn a_frame_checks_its_size_and_reads_windows_byte_order() {
        assert!(Frame::new(0, 4, Vec::new()).is_none());
        assert!(Frame::new(2, 2, vec![0; 11]).is_none());
        assert!(Frame::new(MAX_SIDE + 1, 1, vec![0; (MAX_SIDE as usize + 1) * 3]).is_none());
        let f = Frame::from_bgra(2, 1, &[1, 2, 3, 255, 10, 20, 30, 0]).unwrap();
        assert_eq!(f.rgb(), [3, 2, 1, 30, 20, 10]);
        assert_eq!((f.width(), f.height()), (2, 1));
        assert!(Frame::from_bgra(2, 1, &[0; 7]).is_none());
    }

    #[test]
    fn a_flat_frame_is_blank_and_a_picture_is_not() {
        assert!(flat(320, 200, [0, 0, 0]).is_blank());
        assert!(flat(320, 200, [90, 90, 90]).is_blank());
        assert!(flat(1, 1, [255, 255, 255]).is_blank());
        assert!(!picture(320, 200).is_blank());
        // A black frame with one bright panel is a screen, not a failed capture.
        let mut rgb = vec![0u8; 320 * 200 * 3];
        for y in 50..150 {
            for x in 100..220 {
                rgb[(y * 320 + x) * 3] = 250;
            }
        }
        assert!(!Frame::new(320, 200, rgb).unwrap().is_blank());
    }

    #[test]
    fn the_fingerprint_follows_the_layout_not_the_noise() {
        let a = picture(640, 360);
        // The same screen with a little noise and at another size.
        let mut noisy = a.rgb().to_vec();
        for (i, v) in noisy.iter_mut().enumerate() {
            *v = v.saturating_add((i % 3) as u8);
        }
        let noisy = Frame::new(640, 360, noisy).unwrap();
        assert!(distance(a.fingerprint(), noisy.fingerprint()) <= 3);
        assert!(distance(a.fingerprint(), picture(320, 180).fingerprint()) <= 6);
        // Another screen: the same picture mirrored.
        let mut mirrored = Vec::with_capacity(a.rgb().len());
        for row in a.rgb().as_chunks::<{ 640 * 3 }>().0 {
            for px in row.as_chunks::<3>().0.iter().rev() {
                mirrored.extend_from_slice(px);
            }
        }
        let mirrored = Frame::new(640, 360, mirrored).unwrap();
        assert!(distance(a.fingerprint(), mirrored.fingerprint()) >= 20);
        assert_eq!(distance(0, u64::MAX), 64);
        // Tiny frames have a fingerprint too.
        let _ = flat(1, 1, [1, 2, 3]).fingerprint();
        let _ = picture(5, 3).fingerprint();
    }

    #[test]
    fn base64_matches_the_rfc_vectors() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), coded);
        }
        assert_eq!(base64(&[0xFF, 0xFE, 0xFD]), "//79");
    }

    /// Decodes with an independent decoder and returns the mean absolute error per
    /// channel against the source.
    fn error_after_round_trip(frame: &Frame, quality: u8) -> f64 {
        let jpeg = frame.to_jpeg(quality);
        assert_eq!(&jpeg[..4], &[0xFF, 0xD8, 0xFF, 0xE0]);
        assert_eq!(&jpeg[jpeg.len() - 2..], &[0xFF, 0xD9]);
        let mut decoder = jpeg_decoder::Decoder::new(jpeg.as_slice());
        let pixels = decoder.decode().expect("a decoder reads the file");
        let info = decoder.info().unwrap();
        assert_eq!(
            (u32::from(info.width), u32::from(info.height)),
            (frame.width(), frame.height())
        );
        assert_eq!(info.pixel_format, jpeg_decoder::PixelFormat::RGB24);
        assert_eq!(pixels.len(), frame.rgb().len());
        let total: u64 = pixels
            .iter()
            .zip(frame.rgb())
            .map(|(a, b)| u64::from(a.abs_diff(*b)))
            .sum();
        total as f64 / pixels.len() as f64
    }

    #[test]
    fn the_jpeg_decodes_to_the_same_picture() {
        // Smooth pictures of sizes that do and do not fill whole 8 by 8 blocks.
        for (w, h) in [
            (64u32, 48u32),
            (37, 21),
            (8, 8),
            (9, 17),
            (1, 1),
            (3, 200),
            (320, 180),
        ] {
            let mut rgb = Vec::new();
            for y in 0..h {
                for x in 0..w {
                    rgb.extend_from_slice(&[
                        (x * 2).min(255) as u8,
                        (y * 2).min(255) as u8,
                        (x + y).min(255) as u8,
                    ]);
                }
            }
            let frame = Frame::new(w, h, rgb).unwrap();
            let err = error_after_round_trip(&frame, 90);
            assert!(err < 2.0, "{w}x{h}: mean error {err}");
        }
        // Hard coloured edges (interface text) survive: colour is not subsampled.
        let err = error_after_round_trip(&picture(256, 144), 90);
        assert!(err < 3.0, "checkerboard: mean error {err}");
        // Flat colours come back as themselves.
        for colour in [[0, 0, 0], [255, 255, 255], [200, 30, 30], [20, 40, 220]] {
            let err = error_after_round_trip(&flat(40, 24, colour), 85);
            assert!(err < 2.5, "{colour:?}: mean error {err}");
        }
    }

    #[test]
    fn quality_trades_size_for_error() {
        let frame = picture(256, 144);
        let (low, high) = (frame.to_jpeg(30), frame.to_jpeg(95));
        assert!(low.len() < high.len());
        let (e_low, e_high) = (
            error_after_round_trip(&frame, 30),
            error_after_round_trip(&frame, 95),
        );
        assert!(e_high < e_low, "{e_high} < {e_low}");
        assert!(e_high < 2.0, "{e_high}");
        // Far smaller than the raw pixels.
        assert!(high.len() < frame.rgb().len() / 2);
        // Out-of-range qualities are clamped, not refused.
        assert_eq!(frame.to_jpeg(0), frame.to_jpeg(1));
        assert_eq!(frame.to_jpeg(200), frame.to_jpeg(100));
    }

    #[test]
    fn noise_exercises_every_code_path_and_still_decodes() {
        // Pseudo-random pixels: long zero runs are rare, big coefficients are common.
        let (w, h) = (96u32, 80u32);
        let mut state = 0x1234_5678u32;
        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        for _ in 0..w * h * 3 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            rgb.push((state >> 24) as u8);
        }
        let frame = Frame::new(w, h, rgb).unwrap();
        for quality in [10, 50, 100] {
            let err = error_after_round_trip(&frame, quality);
            assert!(err < 80.0, "quality {quality}: mean error {err}");
        }
        // At full quality even noise comes back close in brightness.
        let jpeg = frame.to_jpeg(100);
        let mut decoder = jpeg_decoder::Decoder::new(jpeg.as_slice());
        let pixels = decoder.decode().unwrap();
        let back = Frame::new(w, h, pixels).unwrap();
        let mut diff = 0u64;
        for y in 0..h {
            for x in 0..w {
                diff += u64::from(frame.luma(x, y).abs_diff(back.luma(x, y)));
            }
        }
        assert!(diff / u64::from(w * h) < 6, "{}", diff / u64::from(w * h));
    }

    #[test]
    fn crop_norm_extracts_exact_subregion_and_rejects_invalid_bounds() {
        let mut rgb = Vec::with_capacity(200 * 100 * 3);
        for y in 0..100u32 {
            for x in 0..200u32 {
                let col = if x >= 100 && y >= 50 {
                    [220u8, 40, 10]
                } else {
                    [10u8, 20, 30]
                };
                rgb.extend_from_slice(&col);
            }
        }
        let full = Frame::new(200, 100, rgb).unwrap();
        let bottom_right = full.crop_norm([500, 500, 500, 500]).unwrap();
        assert_eq!((bottom_right.width(), bottom_right.height()), (100, 50));
        assert_eq!(bottom_right.pixel(0, 0), [220, 40, 10]);
        assert_eq!(bottom_right.pixel(99, 49), [220, 40, 10]);

        assert!(full.crop_norm([500, 500, 0, 100]).is_none());
        assert!(full.crop_norm([600, 500, 500, 100]).is_none());
    }

    #[test]
    fn resize_fit_preserves_aspect_and_never_upscales() {
        let small = flat(320, 180, [100, 150, 200]);
        assert_eq!(small.resize_fit(1280), small);

        let big = flat(1920, 1080, [100, 150, 200]);
        let scaled = big.resize_fit(640);
        assert_eq!((scaled.width(), scaled.height()), (640, 360));
        assert_eq!(scaled.pixel(0, 0), [100, 150, 200]);
    }

    #[test]
    fn thumbnail_diff_score_distinguishes_identical_vs_changed_screens() {
        let a = flat(192, 120, [20, 20, 20]);
        let b = flat(192, 120, [20, 20, 20]);
        let c = flat(192, 120, [220, 220, 220]);
        assert_eq!(a.diff_score(&b), 0.0);
        assert!(a.diff_score(&c) > 190.0, "diff={}", a.diff_score(&c));
        assert!(a.thumbnail().diff_ratio(&c.thumbnail()) > 0.75);
    }

    #[test]
    fn bar_fill_ratio_tracks_unlabeled_hud_bar_levels() {
        let make_bar = |fill_cols: u32| {
            let (w, h) = (100u32, 20u32);
            let mut rgb = Vec::with_capacity((w * h * 3) as usize);
            for _y in 0..h {
                for x in 0..w {
                    if x < fill_cols {
                        rgb.extend_from_slice(&[220, 40, 40]); // bright red HP fill
                    } else {
                        rgb.extend_from_slice(&[18, 18, 22]); // dark empty track
                    }
                }
            }
            Frame::new(w, h, rgb).unwrap()
        };
        assert_eq!(make_bar(0).bar_fill_ratio(), 0.0);
        assert!((make_bar(25).bar_fill_ratio() - 0.25).abs() <= 0.02);
        assert!((make_bar(50).bar_fill_ratio() - 0.50).abs() <= 0.02);
        assert!((make_bar(75).bar_fill_ratio() - 0.75).abs() <= 0.02);
        assert_eq!(make_bar(100).bar_fill_ratio(), 1.0);
    }

    #[test]
    fn small_hud_changes_survive_the_early_cutoff() {
        let a = flat(96, 60, [20; 3]);
        for n in [0, 1, 5, 6, 7, 100] {
            let mut b = a.clone();
            b.rgb[..3 * n].fill(230);
            assert_eq!(a.differences_up_to(&b, 6), n.min(6));
            assert_eq!(a.differs(&b), n);
        }
    }

    #[test]
    fn a_grid_survives_its_hex_form_and_counts_the_cells_that_differ() {
        let plain = flat(192, 120, [40, 40, 40]).thumbnail();
        assert_eq!(Thumbnail::from_hex(&plain.to_hex()), Some(plain.clone()));
        assert!(plain.is_flat());
        // A 20 x 10 pixel patch covers 10 x 5 cells.
        let mut rgb = vec![40u8; 192 * 120 * 3];
        for y in 0..10 {
            for x in 0..20 {
                rgb[(y * 192 + x) * 3..][..3].fill(90);
            }
        }
        let patch = Frame::new(192, 120, rgb).unwrap().thumbnail();
        assert!(!patch.is_flat());
        assert_eq!(plain.cells_over(&patch, 49), 50);
        assert_eq!(plain.cells_over(&patch, 50), 0);
        for bad in [
            String::new(),
            "zz".repeat(5760),
            "00".repeat(5759),
            "é".repeat(5760),
        ] {
            assert_eq!(Thumbnail::from_hex(&bad), None);
        }
    }

    #[test]
    fn damage_flash_score_detects_red_vignette_over_neutral_scene() {
        let neutral = flat(160, 90, [40, 45, 50]);
        assert_eq!(neutral.damage_flash_score(), 0.0);

        let (w, h) = (160u32, 90u32);
        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                let border = x < 18 || x >= w - 18 || y < 10 || y >= h - 10;
                if border {
                    rgb.extend_from_slice(&[210, 25, 25]);
                } else {
                    rgb.extend_from_slice(&[40, 45, 50]);
                }
            }
        }
        let hit = Frame::new(w, h, rgb).unwrap();
        assert!(
            hit.damage_flash_score() > 0.65,
            "score={}",
            hit.damage_flash_score()
        );
    }
}
