//! The host's money (`--money <n>`, `--mode present` only): something for the Autopilot
//! live run in CI to find, with known answers. This half is plain Rust, compiled and
//! tested everywhere; the window, the drawing and the window procedure that use it are
//! in `dx12.rs`.
//!
//! - The money lives in a heap allocation of its own ([`leak`]), so a memory scan finds
//!   it in private memory. Every frame reads it from there.
//! - Every frame clears the window's [`WIDTH`] by [`HEIGHT`] client area as [`BANDS`]
//!   vertical bands of [`BAND_WIDTH`] pixels ([`band_rect`], [`band_colours`]): band 0
//!   is the screen colour [`SCREEN_RGB`], bands 1 to 4 are the money's thousands,
//!   hundreds, tens and ones as greys of level `digit * 25 + 10`. 128 is a multiple of
//!   16, so the JPEG blocks of a picture of the client area never straddle two bands.
//! - SPACE spends [`SPEND`] when the money holds at least that ([`spend`]). For
//!   [`EFFECT_FOR`] after a spend every frame calls [`spend_effect`] ([`SpendEffect`]),
//!   so a stack sampler sees a function that runs after each spend and never at idle.
//! - E (look) changes nothing, but for [`EFFECT_FOR`] after it every frame calls
//!   [`look_effect`], a function of its own: the action hunt's competing action, whose
//!   function must not be taken for the spend's.
//! - The host prints where the money is and where `spend_effect` and `look_effect` are
//!   ([`start_line`], [`effect_line`], [`look_effect_line`]), and a line whenever the
//!   value a frame draws differs from the last frame's ([`change_line`]).
//!
//! The heap allocation is the only plain `i32` copy of the money that follows it: the
//! frames keep the last value drawn inverted, and the lines are built as text without
//! a reference to a number. A scan that narrows by the money's changes then ends at that
//! one address, and its watch sees one writer: the window procedure's `fetch_sub`.

// The Windows host uses all of this; elsewhere only the tests do.
#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt;
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The most money `--money` takes: four digits.
pub const MAX_MONEY: i32 = 9999;
/// What one press of SPACE spends.
pub const SPEND: i32 = 20;
/// Width of the client area and of the swapchain with `--money`, in pixels.
pub const WIDTH: i32 = 640;
/// Height of the client area and of the swapchain with `--money`, in pixels.
pub const HEIGHT: i32 = 360;
/// The bands across the client area: the screen colour, then four digits.
pub const BANDS: usize = 5;
/// Width of one band, in pixels.
pub const BAND_WIDTH: i32 = WIDTH / BANDS as i32;
/// Band 0: the colour of the screen the run directions call `hud`.
pub const SCREEN_RGB: [u8; 3] = [30, 180, 60];
/// How long after a spend frames call [`spend_effect`].
pub const EFFECT_FOR: Duration = Duration::from_millis(300);
/// How long one call of [`spend_effect`] works.
pub const EFFECT_WORK: Duration = Duration::from_millis(3);
/// Steps of arithmetic between two looks at the clock in [`spend_effect`]: a few
/// microseconds, so nearly all of its time is spent in its own code.
const EFFECT_BATCH: u32 = 1024;
/// What every line of the host starts with.
const PREFIX: &str = "dummy-dx12-host: ";

// A small runtime registry for the real recorder to discover. Both the names and
// the aligned (name, function) pairs live in the host image, not on the heap. The
// file contains only zeroes here. Each name starts and ends next to a NUL.
const ROWS: usize = 8;
static NAMES: [[AtomicU8; 32]; ROWS] = [const { [const { AtomicU8::new(0) }; 32] }; ROWS];
static REGISTRY: [[AtomicUsize; 2]; ROWS] = [const { [const { AtomicUsize::new(0) }; 2] }; ROWS];

/// Build the money HUD's name table before the first frame, including in harvest runs.
pub fn register_hud() {
    let handlers = [
        ("SpendEffect", spend_effect as *const ()),
        ("LookEffect", look_effect as *const ()),
        ("Spend", spend as *const ()),
        ("Bands", bands_rgb as *const ()),
        ("Colours", band_colours as *const ()),
        ("StartLine", start_line as *const ()),
        ("ChangeLine", change_line as *const ()),
        ("EffectLine", effect_line as *const ()),
    ];
    for ((suffix, target), (name, row)) in handlers.into_iter().zip(NAMES.iter().zip(&REGISTRY)) {
        let label = format!("DummyMoney{suffix}");
        for (slot, byte) in name[1..31].iter().zip(label.bytes()) {
            slot.store(byte, Ordering::Relaxed);
        }
        row[0].store(name[1..].as_ptr() as usize, Ordering::Relaxed);
        row[1].store(target as usize, Ordering::Relaxed);
    }
    // The consumer is the recorder, outside the compiler's view.
    std::hint::black_box((&NAMES, &REGISTRY));
}

/// Puts the money in a heap allocation of its own for the rest of the process: a memory
/// scan finds it in private memory, and every frame reads it from there.
pub fn leak(start: i32) -> &'static AtomicI32 {
    Box::leak(Box::new(AtomicI32::new(start)))
}

/// SPACE with `--money`: when `money` holds at least [`SPEND`], one atomic `fetch_sub`
/// takes [`SPEND`] from it and the answer is `true`; less is left as it is (`false`).
/// The window procedure calls it, so nothing here panics. Only the window procedure
/// spends; the check and the subtraction are two steps, so a write from outside the
/// host between them (a debugger's) is not guarded against.
pub fn spend(money: &AtomicI32) -> bool {
    if money.load(Ordering::Acquire) < SPEND {
        return false;
    }
    money.fetch_sub(SPEND, Ordering::AcqRel);
    true
}

/// The digits the bands show: thousands, hundreds, tens and ones. A value outside 0 to
/// [`MAX_MONEY`] (a test value written from outside) is shown as the nearer end.
fn digits(money: i32) -> [u8; 4] {
    let n = money.clamp(0, MAX_MONEY);
    [n / 1000, n / 100, n / 10, n].map(|v| (v % 10) as u8)
}

/// The grey level of a digit's band: `digit * 25 + 10`.
fn grey(digit: u8) -> u8 {
    digit.min(9) * 25 + 10
}

/// The five bands' colours as 8-bit RGB: [`SCREEN_RGB`], then a grey per digit.
pub fn bands_rgb(money: i32) -> [[u8; 3]; BANDS] {
    let [a, b, c, d] = digits(money).map(|digit| [grey(digit); 3]);
    [SCREEN_RGB, a, b, c, d]
}

/// The five bands' colours as the RGBA floats `ClearRenderTargetView` takes. The back
/// buffer is 8-bit UNORM, so level `v` is `v / 255`; alpha is 1.
pub fn band_colours(money: i32) -> [[f32; 4]; BANDS] {
    bands_rgb(money).map(|[r, g, b]| {
        [
            f32::from(r) / 255.0,
            f32::from(g) / 255.0,
            f32::from(b) / 255.0,
            1.0,
        ]
    })
}

/// Band `band`'s rectangle in the client area: left, top, right, bottom.
pub const fn band_rect(band: usize) -> [i32; 4] {
    let left = band as i32 * BAND_WIDTH;
    [left, 0, left + BAND_WIDTH, HEIGHT]
}

/// When frames call an effect: from the first frame that sees a new press (a spend for
/// [`spend_effect`], a look for [`look_effect`]) until [`EFFECT_FOR`] after it. A press
/// in that time starts it again.
#[derive(Debug, Default)]
pub struct SpendEffect {
    /// The presses counted so far, as the window procedure counts them.
    seen: u64,
    /// Until when frames call it.
    until: Option<Instant>,
}

impl SpendEffect {
    /// Whether the frame at `now` calls the effect, given the count of presses so far.
    pub fn frame(&mut self, presses: u64, now: Instant) -> bool {
        if presses != self.seen {
            self.seen = presses;
            self.until = now.checked_add(EFFECT_FOR);
        }
        match self.until {
            Some(until) if now < until => true,
            _ => {
                self.until = None;
                false
            }
        }
    }
}

/// What the frames keep from one to the next.
#[derive(Debug)]
pub struct MoneyFrames {
    /// The value the last frame drew, inverted (`!value`), so the heap allocation stays
    /// the only plain copy of the money that follows it.
    last_inverted: i32,
    effect: SpendEffect,
    look: SpendEffect,
}

/// One frame with `--money`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Frame {
    /// The colours to clear the bands with.
    pub colours: [[f32; 4]; BANDS],
    /// The change line, when this frame draws another value than the last one.
    pub line: Option<Line>,
    /// Whether this frame calls [`spend_effect`].
    pub effect: bool,
    /// Whether this frame calls [`look_effect`].
    pub look: bool,
}

impl MoneyFrames {
    /// Before the first frame; `start` is the money the start line names.
    pub fn new(start: i32) -> Self {
        Self {
            last_inverted: !start,
            effect: SpendEffect::default(),
            look: SpendEffect::default(),
        }
    }

    /// One frame: reads the money from its heap allocation, and says how to draw it,
    /// whether to print a change line and whether to call [`spend_effect`] and
    /// [`look_effect`]. `spends` and `looks` are the counts of spends and looks so far,
    /// `now` the frame's time.
    pub fn frame(&mut self, money: &AtomicI32, spends: u64, looks: u64, now: Instant) -> Frame {
        let effect = self.effect.frame(spends, now);
        let look = self.look.frame(looks, now);
        let drawn = money.load(Ordering::Acquire);
        let last = !self.last_inverted;
        self.last_inverted = !drawn;
        Frame {
            colours: band_colours(drawn),
            line: (drawn != last).then(|| change_line(last, drawn)),
            effect,
            look,
        }
    }
}

/// Room for the longest line, `money -2147483648 -> -2147483648` with the prefix.
const LINE_MAX: usize = 64;

/// One line for stdout, ending in `\n`, built without the heap and without a reference
/// to a number (as `format!` would take), so printing it leaves no plain copy of the
/// money on the stack.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Line {
    bytes: [u8; LINE_MAX],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            bytes: [0; LINE_MAX],
            len: 0,
        }
    }

    /// Appends bytes; what does not fit is left out (every line here fits).
    fn push(mut self, text: &[u8]) -> Self {
        for &b in text {
            if self.len < LINE_MAX {
                self.bytes[self.len] = b;
                self.len += 1;
            }
        }
        self
    }

    /// Appends `n` in decimal.
    fn int(self, n: i32) -> Self {
        let mut v = i64::from(n).unsigned_abs();
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let line = if n < 0 { self.push(b"-") } else { self };
        line.push(&digits[at..])
    }

    /// Appends `n` in lower-case hex after `0x`.
    fn hex(self, n: u64) -> Self {
        let mut digits = [0u8; 16];
        let mut at = digits.len();
        let mut v = n;
        loop {
            at -= 1;
            digits[at] = b"0123456789abcdef"[(v & 0xF) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        self.push(b"0x").push(&digits[at..])
    }

    /// The line's bytes, `\n` included.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The line as text.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

/// `dummy-dx12-host: money <n> at 0x<address>`: the money at start, and where it lives.
pub fn start_line(money: i32, address: usize) -> Line {
    Line::new()
        .push(PREFIX.as_bytes())
        .push(b"money ")
        .int(money)
        .push(b" at ")
        .hex(address as u64)
        .push(b"\n")
}

/// `dummy-dx12-host: spend effect at rva 0x<rva>`: where [`spend_effect`] is in the EXE.
pub fn effect_line(rva: usize) -> Line {
    Line::new()
        .push(PREFIX.as_bytes())
        .push(b"spend effect at rva ")
        .hex(rva as u64)
        .push(b"\n")
}

/// `dummy-dx12-host: look effect at rva 0x<rva>`: where [`look_effect`] is in the EXE.
pub fn look_effect_line(rva: usize) -> Line {
    Line::new()
        .push(PREFIX.as_bytes())
        .push(b"look effect at rva ")
        .hex(rva as u64)
        .push(b"\n")
}

/// `dummy-dx12-host: money <old> -> <new>`: the value a frame draws is not the last
/// frame's (a spend, a test value written from outside, or its restore).
pub fn change_line(old: i32, new: i32) -> Line {
    Line::new()
        .push(PREFIX.as_bytes())
        .push(b"money ")
        .int(old)
        .push(b" -> ")
        .int(new)
        .push(b"\n")
}

/// The work the host does for [`EFFECT_FOR`] after a spend, about [`EFFECT_WORK`] per
/// call: arithmetic in a function of its own, so a stack sampler sees it run after each
/// spend and never at idle. It is never inlined, and it reads the clock, so it has a
/// stack frame and an entry in the EXE's exception directory, by which a sampler names
/// a function. Returns the arithmetic's result, so the work cannot be left out.
#[inline(never)]
pub fn spend_effect() -> u64 {
    let start = Instant::now();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while start.elapsed() < EFFECT_WORK {
        for _ in 0..EFFECT_BATCH {
            x = std::hint::black_box(x.rotate_left(5) ^ x.wrapping_mul(0x2545_F491_4F6C_DD1D));
        }
    }
    x
}

/// The work the host does for [`EFFECT_FOR`] after a look (E): the same amount as
/// [`spend_effect`], in a function of its own with other arithmetic, so the linker
/// cannot fold the two into one and a sampler tells them apart.
#[inline(never)]
pub fn look_effect() -> u64 {
    let start = Instant::now();
    let mut x: u64 = 0xD1B5_4A32_D192_ED03;
    while start.elapsed() < EFFECT_WORK {
        for _ in 0..EFFECT_BATCH {
            x = std::hint::black_box(x.rotate_right(11).wrapping_add(x ^ 0xA076_1D64_78BD_642F));
        }
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harvest_registry_is_built_at_startup_with_the_spend_effect() {
        assert!(REGISTRY
            .iter()
            .flatten()
            .all(|slot| slot.load(Ordering::Relaxed) == 0));
        register_hud();
        assert_eq!(
            std::mem::size_of_val(&REGISTRY[0]),
            2 * std::mem::size_of::<usize>()
        );
        let mut labels = std::collections::BTreeSet::new();
        for (name, row) in NAMES.iter().zip(&REGISTRY) {
            assert_eq!(row[0].load(Ordering::Relaxed), name[1..].as_ptr() as usize);
            assert_ne!(row[1].load(Ordering::Relaxed), 0);
            let bytes = name.each_ref().map(|b| b.load(Ordering::Relaxed));
            assert_eq!(bytes[0], 0);
            let label = std::ffi::CStr::from_bytes_until_nul(&bytes[1..])
                .unwrap()
                .to_str()
                .unwrap();
            assert!(label.starts_with("DummyMoney"));
            assert!(labels.insert(label.to_owned()));
        }
        assert!(labels.contains("DummyMoneySpendEffect"));
        assert_eq!(
            REGISTRY[0][1].load(Ordering::Relaxed),
            spend_effect as *const () as usize
        );
    }

    fn rgb(colour: [f32; 4]) -> [u8; 3] {
        let level = |v: f32| (v * 255.0).round() as u8;
        [level(colour[0]), level(colour[1]), level(colour[2])]
    }

    /// What the screens helper reads back: each grey band's digit.
    fn read_bands(bands: [[u8; 3]; BANDS]) -> i32 {
        bands[1..]
            .iter()
            .fold(0, |n, band| n * 10 + (i32::from(band[0]) - 10) / 25)
    }

    #[test]
    fn the_bands_show_the_screen_colour_then_four_digits() {
        let greys = |d: [u8; 4]| d.map(|digit| [digit * 25 + 10; 3]);
        for (money, digits) in [
            (4321, [4, 3, 2, 1]),
            (0, [0, 0, 0, 0]),
            (9999, [9, 9, 9, 9]),
            (20, [0, 0, 2, 0]),
            (4301, [4, 3, 0, 1]),
        ] {
            let bands = bands_rgb(money);
            assert_eq!(bands[0], [30, 180, 60], "{money}");
            assert_eq!(bands[1..], greys(digits), "{money}");
            let colours = band_colours(money);
            for (colour, band) in colours.iter().zip(bands) {
                assert_eq!(rgb(*colour), band, "{money}");
                assert_eq!(colour[3], 1.0);
            }
        }
        assert_eq!(
            band_colours(4321)[0],
            [30.0 / 255.0, 180.0 / 255.0, 60.0 / 255.0, 1.0]
        );
        assert_eq!(bands_rgb(4321)[1..], [[110; 3], [85; 3], [60; 3], [35; 3]]);
    }

    #[test]
    fn every_money_reads_back_from_its_bands() {
        for money in 0..=MAX_MONEY {
            assert_eq!(read_bands(bands_rgb(money)), money);
        }
        // A value written from outside the range shows as the nearer end.
        assert_eq!(read_bands(bands_rgb(10_006)), 9999);
        assert_eq!(read_bands(bands_rgb(-7)), 0);
        assert_eq!(read_bands(bands_rgb(i32::MIN)), 0);
    }

    #[test]
    fn the_bands_tile_the_client_area_in_blocks_of_16() {
        let rects: Vec<[i32; 4]> = (0..BANDS).map(band_rect).collect();
        assert_eq!(
            rects,
            [
                [0, 0, 128, 360],
                [128, 0, 256, 360],
                [256, 0, 384, 360],
                [384, 0, 512, 360],
                [512, 0, 640, 360],
            ]
        );
        assert_eq!(rects[BANDS - 1][2], WIDTH);
        assert!(rects.iter().all(|r| r[0] % 16 == 0 && r[2] % 16 == 0));
    }

    #[test]
    fn a_spend_takes_20_only_when_there_is_20() {
        let money = AtomicI32::new(4321);
        assert!(spend(&money));
        assert_eq!(money.load(Ordering::Acquire), 4301);

        let money = AtomicI32::new(100);
        for want in [80, 60, 40, 20, 0] {
            assert!(spend(&money));
            assert_eq!(money.load(Ordering::Acquire), want);
        }
        for _ in 0..3 {
            assert!(!spend(&money));
            assert_eq!(money.load(Ordering::Acquire), 0);
        }
        for left in [19, 1, -5, i32::MIN] {
            let money = AtomicI32::new(left);
            assert!(!spend(&money));
            assert_eq!(money.load(Ordering::Acquire), left);
        }
    }

    #[test]
    fn the_money_has_a_heap_allocation_of_its_own() {
        let a = leak(4321);
        let b = leak(4321);
        assert_eq!(a.load(Ordering::Acquire), 4321);
        assert_ne!(a.as_ptr(), b.as_ptr());
        assert!(spend(a));
        assert_eq!(
            (a.load(Ordering::Acquire), b.load(Ordering::Acquire)),
            (4301, 4321)
        );
    }

    #[test]
    fn frames_within_300_ms_after_a_spend_call_the_effect() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut effect = SpendEffect::default();
        // Idle: never.
        for ms in [0, 16, 500, 5000] {
            assert!(!effect.frame(0, at(ms)), "idle at {ms} ms");
        }
        // The first frame that sees the spend, and every frame for 300 ms after it.
        for (ms, want) in [
            (6000, true),
            (6016, true),
            (6150, true),
            (6299, true),
            (6300, false),
            (6316, false),
            (9000, false),
        ] {
            assert_eq!(effect.frame(1, at(ms)), want, "at {ms} ms");
        }
        // A spend inside the window starts it again; two spends in one frame count once.
        assert!(effect.frame(2, at(10_000)));
        assert!(effect.frame(4, at(10_200)));
        assert!(effect.frame(4, at(10_499)));
        assert!(!effect.frame(4, at(10_500)));
    }

    #[test]
    fn frames_print_a_line_when_the_drawn_value_changes() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let money = AtomicI32::new(4321);
        let mut frames = MoneyFrames::new(4321);

        let first = frames.frame(&money, 0, 0, at(0));
        assert_eq!(first.line, None);
        assert!(!first.effect);
        assert_eq!(first.colours, band_colours(4321));

        // A spend: the money drops in the window procedure, the next frame draws it.
        assert!(spend(&money));
        let spent = frames.frame(&money, 1, 0, at(16));
        assert_eq!(
            spent.line.map(|l| l.as_str().to_owned()).as_deref(),
            Some("dummy-dx12-host: money 4321 -> 4301\n")
        );
        assert!(spent.effect);
        assert_eq!(spent.colours, band_colours(4301));
        let next = frames.frame(&money, 1, 0, at(32));
        assert_eq!((next.line, next.effect), (None, true));

        // The mutation check's test value, then its restore.
        money.store(4308, Ordering::Release);
        let line = |f: Frame| f.line.map(|l| l.as_str().to_owned());
        assert_eq!(
            line(frames.frame(&money, 1, 0, at(1000))).as_deref(),
            Some("dummy-dx12-host: money 4301 -> 4308\n")
        );
        money.store(4301, Ordering::Release);
        assert_eq!(
            line(frames.frame(&money, 1, 0, at(1016))).as_deref(),
            Some("dummy-dx12-host: money 4308 -> 4301\n")
        );
        assert_eq!(line(frames.frame(&money, 1, 0, at(1032))), None);

        // The last value drawn is kept inverted: no plain copy of the money.
        assert_eq!(frames.last_inverted, !4301);
        assert_ne!(frames.last_inverted, 4301);
    }

    #[test]
    fn a_change_before_the_first_frame_is_printed_too() {
        let money = AtomicI32::new(4301);
        let mut frames = MoneyFrames::new(4321);
        let frame = frames.frame(&money, 1, 0, Instant::now());
        assert_eq!(
            frame.line.map(|l| l.as_str().to_owned()).as_deref(),
            Some("dummy-dx12-host: money 4321 -> 4301\n")
        );
    }

    #[test]
    fn the_lines_are_the_contracts() {
        assert_eq!(
            start_line(4321, 0x1F_2E3D_4C50).as_str(),
            "dummy-dx12-host: money 4321 at 0x1f2e3d4c50\n"
        );
        assert_eq!(
            effect_line(0x1_A2B0).as_str(),
            "dummy-dx12-host: spend effect at rva 0x1a2b0\n"
        );
        assert_eq!(
            change_line(4321, 4301).as_str(),
            "dummy-dx12-host: money 4321 -> 4301\n"
        );
        assert_eq!(
            format!("{:?}", change_line(20, 0)),
            "\"dummy-dx12-host: money 20 -> 0\\n\""
        );
    }

    #[test]
    fn the_lines_match_std_formatting_everywhere() {
        let ints = [
            0,
            1,
            9,
            10,
            20,
            4321,
            9999,
            10_000,
            -1,
            -20,
            i32::MAX,
            i32::MIN,
        ];
        for a in ints {
            for b in ints {
                assert_eq!(
                    change_line(a, b).as_str(),
                    format!("dummy-dx12-host: money {a} -> {b}\n")
                );
            }
            for addr in [0usize, 0xF, 0x10, 0x7FF6_1234_5670, usize::MAX] {
                assert_eq!(
                    start_line(a, addr).as_str(),
                    format!("dummy-dx12-host: money {a} at {addr:#x}\n")
                );
                assert_eq!(
                    effect_line(addr).as_str(),
                    format!("dummy-dx12-host: spend effect at rva {addr:#x}\n")
                );
            }
        }
    }

    #[test]
    fn a_look_runs_its_own_effect_and_leaves_the_money() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let money = AtomicI32::new(4321);
        let mut frames = MoneyFrames::new(4321);
        let idle = frames.frame(&money, 0, 0, at(0));
        assert!(!idle.look && !idle.effect);
        // A look: its effect runs for 300 ms, the spend's does not, the money stays.
        for ms in [16, 150, 299] {
            let f = frames.frame(&money, 0, 1, at(ms));
            assert!(f.look && !f.effect, "at {ms} ms");
            assert_eq!(f.line, None);
            assert_eq!(f.colours, band_colours(4321));
        }
        assert!(!frames.frame(&money, 0, 1, at(400)).look);
        // A spend during no look runs the spend's effect alone.
        let f = frames.frame(&money, 1, 1, at(1000));
        assert!(f.effect && !f.look);
    }

    #[test]
    fn the_look_effect_is_a_function_of_its_own_and_works_for_about_3_ms() {
        assert_ne!(
            spend_effect as fn() -> u64 as usize,
            look_effect as fn() -> u64 as usize
        );
        assert_eq!(
            look_effect_line(0x1a2b).as_str(),
            "dummy-dx12-host: look effect at rva 0x1a2b\n"
        );
        let start = Instant::now();
        std::hint::black_box(look_effect());
        let took = start.elapsed();
        assert!(took >= EFFECT_WORK, "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn the_spend_effect_works_for_about_3_ms() {
        let start = Instant::now();
        std::hint::black_box(spend_effect());
        let took = start.elapsed();
        assert!(took >= EFFECT_WORK, "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }
}
