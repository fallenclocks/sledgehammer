//! catch --process Game.exe --out <private folder> [--folder "saved games\cd projekt red"] [--cell HEX[:size]]...
//!       [--entry RVA]... [--find VALUE[:CLASS RVA:OFFSET]] [--find max:CLASS RVA:OFFSET] [--take REGISTER:NTH[:THROUGH RVA]]... [--seconds 120] [--once] [--hold]
//! Registers are counted from 0 in this order: folder, file (both only with --folder), cells, entries.
#[cfg(not(windows))]
fn main() { eprintln!("this part runs on Windows") }
#[cfg(windows)]
fn main() {
    use sledgehammer_emu::{catch::{self, Plan, Stop, Take}, process};
    let a: Vec<String> = std::env::args().collect();
    let all = |n: &str| -> Vec<String> { a.iter().enumerate().filter(|(_, x)| *x == n).map(|(i, _)| a[i + 1].clone()).collect() };
    let one = |n: &str| all(n).into_iter().next();
    let h = |s: &str| u64::from_str_radix(s.trim_start_matches("exe+").trim_start_matches("0x"), 16).expect("a hex number");
    let name = one("--process").expect("--process Game.exe");
    let pid = match one("--pid") { Some(p) => p.parse().unwrap(), None => { let p = process::find(&name).unwrap(); assert!(p.len() == 1, "{} processes are called {name}: {p:?}; choose one with --pid", p.len()); p[0] } };
    let base = catch::base(pid).unwrap();
    let mut stops = vec![];
    let folder = one("--folder").map(|f| f.to_lowercase());
    if folder.is_some() { stops.push(Stop::Folder); if !a.contains(&"--no-file".into()) { stops.push(Stop::File) } }
    let writes_only = a.contains(&"--writes".into());
    for f in all("--find") {
        let p: Vec<&str> = f.split(':').collect(); let class = (p.len() == 3).then(|| (h(p[1]), h(p[2])));
        if p[0] == "max" {
            let (table, offset) = class.expect("max:CLASS RVA:OFFSET"); let all = catch::objects(pid, table, offset).unwrap();
            println!("{} objects of that class; the largest numbers are {:?}", all.len(), all.iter().take(6).map(|x| x.1).collect::<Vec<_>>());
            if let Some(x) = all.iter().find(|x| x.1 < 1 << 31) { stops.push(Stop::Cell { at: x.0, size: 4, writes_only }) } continue;
        }
        let found = catch::find(pid, p[0].parse().expect("a number"), 4, class).unwrap();
        println!("{} is at {} places{}", p[0], found.len(), if class.is_some() { " of that class" } else { "" });
        for x in found.iter().take(8) { println!("  {x:x}") }
        if let Some(x) = found.first() { if stops.len() < 4 { stops.push(Stop::Cell { at: *x, size: 4, writes_only }) } }
    }
    for c in all("--cell") { let p: Vec<&str> = c.split(':').collect(); stops.push(Stop::Cell { at: h(p[0]), size: p.get(1).map_or(4, |s| s.parse().unwrap()), writes_only }) }
    for e in all("--entry") { stops.push(Stop::Entry { at: base + h(&e) }) }
    if a.contains(&"--only-find".into()) { return }
    assert!(!stops.is_empty() && stops.len() <= 4, "between one and four stops, not {}", stops.len());
    for (i, s) in stops.iter().enumerate() { println!("register {i}: {s:x?}") }
    let take = all("--take").iter().map(|t| { let p: Vec<&str> = t.split(':').collect(); Take { register: p[0].parse().unwrap(), nth: p.get(1).map_or(1, |n| n.parse().unwrap()), through: p.get(2).map(|f| h(f)) } }).collect();
    let plan = Plan { pid, out: one("--out").expect("--out <private folder>").into(), stops, folder: folder.unwrap_or_default(), take, seconds: one("--seconds").map_or(120, |s| s.parse().unwrap()), hold: a.contains(&"--hold".into()), once: a.contains(&"--once".into()) };
    for f in ["stop", "release"] { let _ = std::fs::remove_file(plan.out.join(f)); }
    match catch::watch(&plan) {
        Err(e) => { eprintln!("{e}"); std::process::exit(1) }
        Ok(held) if held.iter().any(|h| h.is_copy()) => { println!("{} copies are kept until {} exists", held.len(), plan.out.join("release").display()); catch::wait_for(&plan.out.join("release")); }
        Ok(_) => {}
    }
}
