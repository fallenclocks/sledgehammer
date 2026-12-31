//! A tiny test subject for the Windows library command. It moves two
//! coordinates and holds a visible balance plus a mirror. Stdin EOF ends it.
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

static MOVING: AtomicBool = AtomicBool::new(true);
static CASH: AtomicU32 = AtomicU32::new(7331);
static MIRROR: AtomicU32 = AtomicU32::new(7331);
static PLACE: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

fn main() -> io::Result<()> {
    std::thread::spawn(|| {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(240) {
            if MOVING.load(Ordering::Relaxed) {
                let time = started.elapsed().as_secs_f32();
                let xyz = [17.1 + time * 2.5, 91.1 + time * 1.2, 11.25];
                for (word, value) in PLACE.iter().zip(xyz) {
                    word.store(value.to_bits(), Ordering::Relaxed);
                }
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        std::process::exit(1);
    });
    let print = || {
        std::hint::black_box((&CASH, &MIRROR, &PLACE));
        println!("balance {}", CASH.load(Ordering::Relaxed));
        io::stdout().flush()
    };
    print()?;
    for line in io::stdin().lock().lines() {
        match line?.as_str() {
            "stand" => MOVING.store(false, Ordering::Relaxed),
            "purchase" => CASH.store(7022, Ordering::Relaxed),
            "end" => break,
            _ => return Err(io::Error::other("unknown fixture action")),
        }
        print()?;
    }
    Ok(())
}
