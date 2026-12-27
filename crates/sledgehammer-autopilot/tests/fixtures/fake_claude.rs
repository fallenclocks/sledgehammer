// A fake `claude` for the model-runner tests. Plain std, so the tests can build it with
// rustc on any platform. It never talks to a model: it plays back a script.
//
// Where it looks: the folder `fake-claude` in its working directory (the run folder), or
// the folder `FAKE_CLAUDE_DIR` names.
// Invocation number N (from 0, the first without an `N.args` file) does this:
//   * writes its arguments, one per line, to `N.args` and its stdin to `N.stdin`;
//   * with `N.linger_ms`, starts a copy of itself that writes `N.lingerer_started`, waits
//     that many milliseconds and then writes `N.lingered` (as node or an MCP server
//     started by `claude` would outlive a kill of `claude` alone);
//   * sleeps `N.sleep_ms` milliseconds, when that file exists;
//   * appends the lines of `N.append` to `../journal.jsonl` of the working directory
//     (`{seq}` becomes the line's number), as the MCP server would;
//   * prints `N.out` to stdout and exits with the code in `N.exit` (default 0).
// With no `N.out` it prints a complaint to stderr and exits 99.
//
// With `--input-format stream-json` (a helper call with pictures, as `claude -p` takes
// it) stdin is one user message line. It checks the line's shape (it needs
// `--output-format stream-json` and `--verbose` too, as `claude` does), decodes every
// JPEG in it, writes their mean colours to `N.colour` (`R G B`, one picture a line) and,
// unless `N.out` says otherwise, answers from the file `screens` in its folder: lines of
// `R G B <answer JSON>` or `* <answer JSON>`, the first whose colour is within 12 of the
// first picture's wins; the answer `refuse` refuses. It answers as `stream-json`: an init
// line and a result line with the answer in `structured_output`.
//
// With the file `bands` in its folder (holding the number of bands, default 5) it reads
// each picture as vertical bands of equal width, as a model would read the screen and a
// number on it: band 0's mean colour is the screen's colour (it picks the `screens` line,
// and goes to `N.colour`), and each further band is a digit, from the thousands down, as
// a grey of level `digit * 25 + 10` (the nearest digit wins). The digits make a value,
// written to `N.value` (one picture a line); `{value}` in the answer becomes it, and
// `{high}` and `{low}` become the numbers above and in its last two digits. A band's
// colour comes from the JPEG blocks that lie wholly inside it, so a block that straddles
// two bands of a real capture mixes nothing in; a band no block fits in whole takes the
// blocks whose middle lies in it.
//
// The MCP crate's end-to-end test program includes this file as a module and calls `main`
// for the helper calls with pictures it is started for, so `main` is `pub`.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// The copy started for `N.linger_ms`: it says it is up, waits, then leaves its mark.
fn linger(marker: PathBuf) {
    let ms: u64 = std::env::var("FAKE_CLAUDE_LINGER_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    fs::write(marker.with_extension("lingerer_started"), b"").expect("write started mark");
    std::thread::sleep(std::time::Duration::from_millis(ms));
    fs::write(&marker, b"").expect("write lingered mark");
}

pub fn main() {
    if let Some(marker) = std::env::var_os("FAKE_CLAUDE_LINGER") {
        linger(PathBuf::from(marker));
        return;
    }
    let cwd = std::env::current_dir().expect("cwd");
    let dir = std::env::var_os("FAKE_CLAUDE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.join("fake-claude"));
    fs::create_dir_all(&dir).expect("script folder");
    let mut n = fs::read_dir(&dir)
        .expect("read script folder")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".args"))
        .count();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Two that start at the same time count the same. The one that makes the file first
    // has the number, and the other takes the next.
    let mut own = loop {
        let path = dir.join(format!("{n}.args"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(file) => break file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => panic!("write args: {e}"),
        }
    };
    own.write_all(args.join("\n").as_bytes())
        .expect("write args");
    drop(own);
    let mut stdin = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin);
    fs::write(dir.join(format!("{n}.stdin")), &stdin).expect("write stdin");

    let file = |ext: &str| -> PathBuf { dir.join(format!("{n}.{ext}")) };
    if let Ok(ms) = fs::read_to_string(file("linger_ms")) {
        // The copy is meant to outlive this process, so nobody waits for it.
        #[allow(clippy::zombie_processes)]
        let _lingering = Command::new(std::env::current_exe().expect("own path"))
            .env("FAKE_CLAUDE_LINGER", file("lingered"))
            .env("FAKE_CLAUDE_LINGER_MS", ms.trim())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the lingering copy");
    }
    if let Ok(ms) = fs::read_to_string(file("sleep_ms")) {
        std::thread::sleep(std::time::Duration::from_millis(
            ms.trim().parse().unwrap_or(0),
        ));
    }
    if let Ok(lines) = fs::read_to_string(file("append")) {
        let journal = cwd.join("journal.jsonl");
        let mut seq = fs::read_to_string(&journal)
            .map(|t| t.lines().count())
            .unwrap_or(0);
        let mut out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal)
            .expect("open journal");
        for line in lines.lines().filter(|l| !l.trim().is_empty()) {
            seq += 1;
            writeln!(out, "{}", line.replace("{seq}", &seq.to_string())).expect("append");
        }
    }
    let streamed = args
        .windows(2)
        .any(|w| w[0] == "--input-format" && w[1] == "stream-json");
    let bands: Option<usize> = fs::read_to_string(dir.join("bands"))
        .ok()
        .map(|t| t.trim().parse().unwrap_or(5).max(2));
    let screens = if streamed {
        match pictures(&args, &stdin, bands) {
            Ok(read) => {
                let lines: Vec<String> = read
                    .iter()
                    .map(|(c, _)| format!("{} {} {}", c[0], c[1], c[2]))
                    .collect();
                fs::write(file("colour"), lines.join("\n")).expect("write colours");
                if bands.is_some() {
                    let values: Vec<String> = read
                        .iter()
                        .map(|(_, v)| v.map_or_else(|| "-".to_owned(), |v| v.to_string()))
                        .collect();
                    fs::write(file("value"), values.join("\n")).expect("write values");
                }
                Some(read[0])
            }
            Err(why) => {
                eprintln!("fake claude: {why}");
                std::process::exit(98);
            }
        }
    } else {
        None
    };
    if let (Some((colour, value)), Err(_)) = (screens, fs::metadata(file("out"))) {
        let Some(answer) = screen_answer(&dir, colour) else {
            eprintln!("fake claude: no screens line for {colour:?}");
            std::process::exit(99);
        };
        let answer = match value {
            Some(v) => answer
                .replace("{value}", &v.to_string())
                .replace("{high}", &(v / 100).to_string())
                .replace("{low}", &(v % 100).to_string()),
            None => answer,
        };
        println!(r#"{{"type":"system","subtype":"init","session_id":"fake-screens"}}"#);
        if answer == "refuse" {
            println!(
                r#"{{"type":"assistant","message":{{"role":"assistant","content":[],"stop_reason":"refusal"}},"session_id":"fake-screens"}}"#
            );
            println!(
                r#"{{"type":"result","subtype":"success","is_error":false,"result":"","stop_reason":"refusal","total_cost_usd":0.0002,"session_id":"fake-screens"}}"#
            );
        } else {
            println!(
                r#"{{"type":"result","subtype":"success","is_error":false,"result":"","structured_output":{answer},"stop_reason":"end_turn","total_cost_usd":0.0004,"session_id":"fake-screens"}}"#
            );
        }
        let _ = std::io::stdout().flush();
        std::process::exit(0);
    }
    match fs::read_to_string(file("out")) {
        Ok(text) => {
            print!("{text}");
            let _ = std::io::stdout().flush();
            let code: i32 = fs::read_to_string(file("exit"))
                .ok()
                .and_then(|t| t.trim().parse().ok())
                .unwrap_or(0);
            std::process::exit(code);
        }
        Err(_) => {
            eprintln!("fake claude: no script for invocation {n}");
            std::process::exit(99);
        }
    }
}

// ---- a helper call with pictures ----

/// What a helper call reads from one picture: its screen colour, and with `bands` the
/// value the digits make.
type Picture = ([u8; 3], Option<u32>);

/// Checks a stream-json helper call and returns, for each picture, its mean colour (or
/// with `bands`, band 0's colour and the value the other bands' digits make).
fn pictures(args: &[String], stdin: &str, bands: Option<usize>) -> Result<Vec<Picture>, String> {
    let has = |a: &str, b: &str| args.windows(2).any(|w| w[0] == a && w[1] == b);
    if !has("--output-format", "stream-json") || !args.iter().any(|a| a == "--verbose") {
        return Err(
            "--input-format stream-json needs --output-format stream-json and --verbose".into(),
        );
    }
    let lines: Vec<&str> = stdin.lines().filter(|l| !l.trim().is_empty()).collect();
    let [line] = lines[..] else {
        return Err(format!(
            "expected one user line on stdin, got {}",
            lines.len()
        ));
    };
    for part in [
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"#,
        r#"{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":""#,
        r#""parent_tool_use_id":null}"#,
    ] {
        if !line.contains(part) {
            return Err(format!("the user line lacks {part}"));
        }
    }
    let mut colours = Vec::new();
    let mut rest = line;
    while let Some(i) = rest.find(r#""data":""#) {
        rest = &rest[i + 8..];
        let end = rest.find('"').ok_or("an image's data does not end")?;
        let bytes = unbase64(&rest[..end].replace("\\/", "/")).ok_or("an image is not base64")?;
        colours.push(match bands {
            None => (mean_colour(&bytes)?, None),
            Some(n) => {
                let list = band_colours(&bytes, n)?;
                (list[0], Some(digits(&list[1..])))
            }
        });
        rest = &rest[end..];
    }
    Ok(colours)
}

/// The value grey bands spell: each band a digit at level `digit * 25 + 10`, the nearest
/// digit winning, the first band the most significant.
fn digits(bands: &[[u8; 3]]) -> u32 {
    bands.iter().fold(0, |acc, c| {
        let level = (f64::from(c[0]) + f64::from(c[1]) + f64::from(c[2])) / 3.0;
        let d = ((level - 10.0) / 25.0).round().clamp(0.0, 9.0) as u32;
        acc * 10 + d
    })
}

/// The answer the `screens` file gives for `colour`.
fn screen_answer(dir: &std::path::Path, colour: [u8; 3]) -> Option<String> {
    let text = fs::read_to_string(dir.join("screens")).ok()?;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(answer) = line.strip_prefix("* ") {
            return Some(answer.trim().to_owned());
        }
        let mut parts = line.splitn(4, ' ');
        let rgb: Vec<i32> = (0..3)
            .filter_map(|_| parts.next().and_then(|p| p.parse().ok()))
            .collect();
        let answer = parts.next().unwrap_or("").trim();
        if rgb.len() == 3
            && rgb
                .iter()
                .zip(colour)
                .all(|(a, b)| (a - i32::from(b)).abs() <= 12)
        {
            return Some(answer.to_owned());
        }
    }
    None
}

fn unbase64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// A Huffman table: for each code length, the first code, the last code (-1: none) and
/// where its values start.
struct Huff {
    mincode: [i32; 17],
    maxcode: [i32; 17],
    valptr: [i32; 17],
    vals: Vec<u8>,
}

fn huff(counts: &[u8], vals: Vec<u8>) -> Huff {
    let mut h = Huff {
        mincode: [0; 17],
        maxcode: [-1; 17],
        valptr: [0; 17],
        vals,
    };
    let (mut code, mut k) = (0i32, 0i32);
    for l in 1..=16 {
        let n = i32::from(counts[l - 1]);
        if n > 0 {
            h.valptr[l] = k;
            h.mincode[l] = code;
            code += n;
            k += n;
            h.maxcode[l] = code - 1;
        }
        code <<= 1;
    }
    h
}

/// The entropy-coded data of a scan, bit by bit, with the 0xFF 0x00 stuffing undone.
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u32,
    left: u32,
}

impl Bits<'_> {
    fn bit(&mut self) -> Option<i32> {
        if self.left == 0 {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            if b == 0xFF {
                // Anything but a stuffed zero is a marker: the data has ended.
                if *self.data.get(self.pos)? != 0 {
                    return None;
                }
                self.pos += 1;
            }
            self.acc = u32::from(b);
            self.left = 8;
        }
        self.left -= 1;
        Some(((self.acc >> self.left) & 1) as i32)
    }

    fn bits(&mut self, n: u8) -> Option<i32> {
        let mut v = 0;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Some(v)
    }

    fn decode(&mut self, h: &Huff) -> Option<u8> {
        let mut code = 0;
        for l in 1..=16 {
            code = (code << 1) | self.bit()?;
            if code <= h.maxcode[l] {
                return h
                    .vals
                    .get((h.valptr[l] + code - h.mincode[l]) as usize)
                    .copied();
            }
        }
        None
    }
}

fn extend(v: i32, s: u8) -> i32 {
    if s == 0 {
        0
    } else if v < (1 << (s - 1)) {
        v - (1 << s) + 1
    } else {
        v
    }
}

/// Component means (before the level shift is undone: plus 128) as a colour.
fn rgb(means: &[f64]) -> [u8; 3] {
    let px = |v: f64| v.round().clamp(0.0, 255.0) as u8;
    if means.len() == 1 {
        return [px(means[0]); 3];
    }
    let (y, cb, cr) = (means[0], means[1] - 128.0, means[2] - 128.0);
    [
        px(y + 1.402 * cr),
        px(y - 0.344_136 * cb - 0.714_136 * cr),
        px(y + 1.772 * cb),
    ]
}

/// The mean colour of a baseline JPEG (one scan, grey or YCbCr), from the DC term of
/// every block: a block's mean is DC times its quantizer over 8, plus 128.
fn mean_colour(jpeg: &[u8]) -> Result<[u8; 3], String> {
    let b = blocks(jpeg)?;
    let means: Vec<f64> = b
        .comps
        .iter()
        .map(|list| {
            let sum: f64 = list.iter().map(|k| k.3).sum();
            sum / (list.len() as f64).max(1.0) / 8.0 + 128.0
        })
        .collect();
    Ok(rgb(&means))
}

/// The mean colour of each of `bands` vertical bands of equal width: from the blocks that
/// lie wholly inside the band when it has any, else from the blocks whose middle lies in
/// it.
fn band_colours(jpeg: &[u8], bands: usize) -> Result<Vec<[u8; 3]>, String> {
    let b = blocks(jpeg)?;
    let band_of = |x: usize| (x * bands / b.width).min(bands - 1);
    let mut out = Vec::new();
    for band in 0..bands {
        let mut means = Vec::new();
        for list in &b.comps {
            let shown: Vec<&(usize, usize, usize, f64)> = list
                .iter()
                .filter(|(left, top, _, _)| *left < b.width && *top < b.height)
                .collect();
            // A block covers its pixels from `left` up to its width, cut at the picture's
            // right edge.
            let whole: Vec<f64> = shown
                .iter()
                .filter(|(left, _, w, _)| {
                    band_of(*left) == band && band_of((left + w).min(b.width) - 1) == band
                })
                .map(|k| k.3)
                .collect();
            let inside = if whole.is_empty() {
                shown
                    .iter()
                    .filter(|(left, _, w, _)| band_of(left + w / 2) == band)
                    .map(|k| k.3)
                    .collect()
            } else {
                whole
            };
            if inside.is_empty() {
                return Err(format!("band {band} of {bands} holds no block"));
            }
            means.push(inside.iter().sum::<f64>() / inside.len() as f64 / 8.0 + 128.0);
        }
        out.push(rgb(&means));
    }
    Ok(out)
}

/// The DC terms of a baseline JPEG's blocks.
struct Blocks {
    width: usize,
    height: usize,
    /// Each component's blocks: left and top pixel, width in pixels, DC times its
    /// quantizer.
    comps: Vec<Vec<(usize, usize, usize, f64)>>,
}

/// Decodes the DC term of every block of a baseline JPEG (one scan, grey or YCbCr).
fn blocks(jpeg: &[u8]) -> Result<Blocks, String> {
    if !jpeg.starts_with(&[0xFF, 0xD8]) {
        return Err("a picture is not a JPEG".into());
    }
    let be = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
    let mut qt = [[1u16; 64]; 4];
    let mut dc: Vec<Option<Huff>> = (0..4).map(|_| None).collect();
    let mut ac: Vec<Option<Huff>> = (0..4).map(|_| None).collect();
    // id, h, v, quantizer table
    let mut comps: Vec<(u8, usize, usize, usize)> = Vec::new();
    let (mut width, mut height) = (0usize, 0usize);
    let mut pos = 2;
    loop {
        if pos + 4 > jpeg.len() || jpeg[pos] != 0xFF {
            return Err(format!("no JPEG marker at byte {pos}"));
        }
        let marker = jpeg[pos + 1];
        if marker == 0xFF {
            pos += 1;
            continue;
        }
        let len = be(&jpeg[pos + 2..]);
        let seg = jpeg
            .get(pos + 4..pos + 2 + len)
            .ok_or("a JPEG segment is cut")?;
        match marker {
            0xDB => {
                let mut i = 0;
                while i < seg.len() {
                    let (wide, t) = (seg[i] >> 4 != 0, usize::from(seg[i] & 15));
                    i += 1;
                    for (k, q) in qt[t].iter_mut().enumerate() {
                        *q = if wide {
                            u16::from_be_bytes([seg[i + 2 * k], seg[i + 2 * k + 1]])
                        } else {
                            u16::from(seg[i + k])
                        };
                    }
                    i += if wide { 128 } else { 64 };
                }
            }
            0xC0 | 0xC1 => {
                height = be(&seg[1..]);
                width = be(&seg[3..]);
                for c in 0..usize::from(seg[5]) {
                    let b = 6 + 3 * c;
                    comps.push((
                        seg[b],
                        usize::from(seg[b + 1] >> 4),
                        usize::from(seg[b + 1] & 15),
                        usize::from(seg[b + 2] & 3),
                    ));
                }
            }
            0xC2 | 0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                return Err("only baseline JPEG is read here".into());
            }
            0xC4 => {
                let mut i = 0;
                while i < seg.len() {
                    let (class, t) = (seg[i] >> 4, usize::from(seg[i] & 3));
                    let counts = &seg[i + 1..i + 17];
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    let table = huff(counts, seg[i + 17..i + 17 + total].to_vec());
                    if class == 0 {
                        dc[t] = Some(table);
                    } else {
                        ac[t] = Some(table);
                    }
                    i += 17 + total;
                }
            }
            0xDD if be(seg) != 0 => return Err("restart intervals are not read here".into()),
            0xDA => {
                let n = usize::from(seg[0]);
                if n != comps.len() || !(n == 1 || n == 3) {
                    return Err("one scan of every component is read here".into());
                }
                let mut scan = Vec::new();
                for k in 0..n {
                    let ci = comps
                        .iter()
                        .position(|c| c.0 == seg[1 + 2 * k])
                        .ok_or("a scan names an unknown component")?;
                    let t = seg[2 + 2 * k];
                    scan.push((ci, usize::from(t >> 4), usize::from(t & 15)));
                }
                let hmax = comps.iter().map(|c| c.1).max().unwrap_or(1);
                let vmax = comps.iter().map(|c| c.2).max().unwrap_or(1);
                let (mcus, per) = if n == 1 {
                    (width.div_ceil(8) * height.div_ceil(8), vec![1])
                } else {
                    (
                        width.div_ceil(8 * hmax) * height.div_ceil(8 * vmax),
                        comps.iter().map(|c| c.1 * c.2).collect(),
                    )
                };
                let mut bits = Bits {
                    data: &jpeg[pos + 2 + len..],
                    pos: 0,
                    acc: 0,
                    left: 0,
                };
                let mut pred = vec![0i32; n];
                let mut out: Vec<Vec<(usize, usize, usize, f64)>> = vec![Vec::new(); n];
                // MCUs a row: one block each without interleaving, else hmax by vmax.
                let row = if n == 1 {
                    width.div_ceil(8)
                } else {
                    width.div_ceil(8 * hmax)
                };
                let cut = || "the picture's data is cut or broken".to_owned();
                for m in 0..mcus {
                    let (mx, my) = (m % row, m / row);
                    for &(ci, td, ta) in &scan {
                        let (dct, act) = (
                            dc[td].as_ref().ok_or("no DC table")?,
                            ac[ta].as_ref().ok_or("no AC table")?,
                        );
                        let (h, v) = if n == 1 {
                            (1, 1)
                        } else {
                            (comps[ci].1.max(1), comps[ci].2.max(1))
                        };
                        let (sx, sy) = if n == 1 { (1, 1) } else { (hmax / h, vmax / v) };
                        for j in 0..per[ci.min(per.len() - 1)] {
                            let s = bits.decode(dct).ok_or_else(cut)?;
                            pred[ci] += extend(bits.bits(s).ok_or_else(cut)?, s);
                            let left = mx * 8 * (h * sx) + (j % h) * 8 * sx;
                            let top = my * 8 * (v * sy) + (j / h) * 8 * sy;
                            out[ci].push((
                                left,
                                top,
                                8 * sx,
                                f64::from(pred[ci]) * f64::from(qt[comps[ci].3][0]),
                            ));
                            let mut k = 1;
                            while k < 64 {
                                let rs = bits.decode(act).ok_or_else(cut)?;
                                let (r, s) = (usize::from(rs >> 4), rs & 15);
                                if s == 0 {
                                    if r == 15 {
                                        k += 16;
                                        continue;
                                    }
                                    break;
                                }
                                bits.bits(s).ok_or_else(cut)?;
                                k += r + 1;
                            }
                        }
                    }
                }
                return Ok(Blocks {
                    width,
                    height,
                    comps: out,
                });
            }
            0xD9 => return Err("the picture has no scan".into()),
            _ => {}
        }
        pos += 2 + len;
    }
}
