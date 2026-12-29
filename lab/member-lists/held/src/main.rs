//! Lab only: runs `member_lists` on the copy that holder.exe holds. `held <program file> <out.tsv>`.
//! Counts go to the screen; names only to the file, which stays on this PC.
use sledgehammer_discover::member_lists::{counts, find, report, Held, Part, Program};
use sledgehammer_scan::pe::PeImage;
use std::io::Write;

#[cfg(not(windows))]
fn map() -> &'static [u8] { panic!("Windows only") }
#[cfg(windows)]
fn map() -> &'static [u8] {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenFileMappingA(access: u32, inherit: i32, name: *const u8) -> *mut std::ffi::c_void;
        fn MapViewOfFile(h: *mut std::ffi::c_void, access: u32, hi: u32, lo: u32, n: usize) -> *const u8;
    }
    unsafe {
        let h = OpenFileMappingA(4, 0, c"Local\\shcopy".as_ptr().cast());
        assert!(!h.is_null(), "no copy is held");
        let p = MapViewOfFile(h, 4, 0, 0, 0);
        assert!(!p.is_null(), "the copy cannot be mapped");
        let head = std::slice::from_raw_parts(p.cast::<u64>(), 4);
        assert_eq!(head[0], 0x5348_434f_5059_3031, "the copy is not ready");
        std::slice::from_raw_parts(p, head[2] as usize)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let file = std::fs::read(&args[1]).unwrap();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let copy = map();
    let word = |at: usize| u64::from_le_bytes(copy[at..at + 8].try_into().unwrap());
    let parts: Vec<Part> = (0..word(8) as usize)
        .map(|i| {
            let e = 32 + i * 32;
            let from = word(e + 16) as usize;
            Part { start: word(e), bytes: &copy[from..from + word(e + 8) as usize], program: word(e + 24) == 0x100_0000 }
        })
        .collect();
    // The program's own headers: same link time and size as in the file.
    let mark = |b: &[u8]| -> Option<(u32, u32)> {
        let half = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
        let pe = half(0x3C)? as usize;
        (b.starts_with(b"MZ")).then_some((half(pe + 8)?, half(pe + 0x50)?))
    };
    let base = parts.iter().find(|p| p.program && mark(p.bytes).is_some() && mark(p.bytes) == mark(&file)).map(|p| p.start);
    eprintln!("program found in the copy: {}", base.is_some());
    let t = std::time::Instant::now();
    let held = Held::new(parts);
    let program = base.map(|base| Program { base, image: &image });
    let found = find(&held, program, &|l| eprintln!("{:6.1} s  {l}", t.elapsed().as_secs_f32()));
    eprintln!("{:6.1} s  done", t.elapsed().as_secs_f32());
    for f in &found {
        let members = f.types.iter().map(|t| t.members.len()).sum::<usize>();
        eprintln!("{} of {} types good, {members} members, {:?}", f.good, f.types.len(), f.layout);
    }
    let r = report("", found);
    eprint!("{}", counts(&r));
    let mut out = std::io::BufWriter::new(std::fs::File::create(&args[2]).unwrap());
    for t in &r.types {
        for f in &t.fields {
            writeln!(out, "{}\t{}\t{}\t{}\t{}\t{}\t{}", t.name, t.size, f.name, f.offset.map_or(-1, i64::from),
                if f.at.is_some() { "getter" } else { "list" }, f.grade.as_deref().unwrap_or(""), f.kind).unwrap();
        }
    }
}
