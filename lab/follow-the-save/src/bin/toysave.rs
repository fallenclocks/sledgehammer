//! toysave <folder> [seconds between saves]: a stand-in for a game with a job system. A frame loop on the main thread changes
//! 1,200 fields; every few seconds it makes a folder, four workers pack a quarter each, and a fifth thread mixes and writes the file.
//! It prints where the fields are, which is the answer key.
use std::sync::{atomic::{AtomicU64, Ordering}, mpsc, Arc, Condvar, Mutex};
#[repr(C)]
struct Unit { kind: u64, health: f32, gold: i32, level: u16, alive: u8, pad: u8, xp: u32 }
struct Jobs { queue: Mutex<Vec<(usize, u64)>>, more: Condvar, done: Mutex<Vec<(usize, Vec<u8>)>>, finished: Condvar }
#[inline(never)]
fn pack(units: &[Unit], out: &mut Vec<u8>) {
    for u in units { out.extend_from_slice(&u.health.to_le_bytes()); out.extend_from_slice(&u.gold.to_le_bytes()); out.extend_from_slice(&u.level.to_le_bytes()); out.push(u.alive); out.extend_from_slice(&u.xp.to_le_bytes()); }
}
fn main() {
    let a: Vec<String> = std::env::args().collect(); let folder = a.get(1).cloned().unwrap_or("toysaves".into()); let every: u64 = a.get(2).map_or(4, |s| s.parse().unwrap());
    let units: &'static mut [Unit] = Box::leak((0..240u32).map(|i| Unit { kind: 7, health: 50.0 + i as f32, gold: 1000 + i as i32 * 7, level: i as u16 % 50, alive: 1, pad: 0, xp: i * 31 }).collect::<Vec<_>>().into_boxed_slice());
    println!("KEY {:x} units {} stride {}", units.as_ptr() as u64, units.len(), std::mem::size_of::<Unit>());
    let at = units.as_ptr() as u64;
    let jobs = Arc::new(Jobs { queue: Mutex::new(vec![]), more: Condvar::new(), done: Mutex::new(vec![]), finished: Condvar::new() });
    let working = Arc::new(AtomicU64::new(0));
    for _ in 0..4 { let (j, k) = (jobs.clone(), working.clone()); std::thread::spawn(move || loop {
        let (i, from) = { let mut q = j.queue.lock().unwrap(); loop { if let Some(x) = q.pop() { break x } q = j.more.wait(q).unwrap() } };
        k.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the main thread waits for all jobs before it changes a unit again.
        let part = unsafe { std::slice::from_raw_parts(from as *const Unit, 60) };
        let mut out = Vec::new(); pack(part, &mut out); j.done.lock().unwrap().push((i, out)); j.finished.notify_one();
    }); }
    let (send, receive) = mpsc::channel::<(std::path::PathBuf, Vec<u8>)>();
    std::thread::spawn(move || for (path, data) in receive { let mut k = 0x5Au8; let mixed: Vec<u8> = data.iter().map(|b| { k = k.wrapping_mul(5).wrapping_add(17); b ^ k }).collect(); std::fs::write(path, mixed).unwrap(); });
    let start = std::time::Instant::now(); let mut saves = 0;
    for frame in 0u64.. {
        for (i, u) in units.iter_mut().enumerate() { u.xp = u.xp.wrapping_add((frame as usize + i) as u32 % 3); }
        if start.elapsed().as_secs() / every > saves {
            saves += 1; let folder = std::path::Path::new(&folder).join(format!("slot{}", saves % 3)); std::fs::create_dir_all(&folder).ok(); std::fs::create_dir(folder.join("part")).ok();
            for i in 0..4 { jobs.queue.lock().unwrap().push((i, at + i as u64 * 60 * std::mem::size_of::<Unit>() as u64)); jobs.more.notify_one(); }
            let mut done = jobs.done.lock().unwrap(); while done.len() < 4 { done = jobs.finished.wait(done).unwrap() }
            done.sort(); let all: Vec<u8> = done.drain(..).flat_map(|d| d.1).collect(); send.send((folder.join("save.dat"), all)).unwrap();
            println!("save {saves}");
        }
        std::thread::sleep(std::time::Duration::from_millis(16));
        if start.elapsed().as_secs() > 900 { break }
    }
}
