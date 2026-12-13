//! Synthetic, self-reporting ledger. No access to any other process.
use std::io::{self, BufRead};

// Use the linker-provided image base so ASLR does not change function IDs.
#[cfg(any(windows, target_os = "linux"))]
extern "C" {
    #[cfg_attr(windows, link_name = "__ImageBase")]
    #[cfg_attr(target_os = "linux", link_name = "__executable_start")]
    static BASE: u8;
}

type Step = fn(&mut Ledger);

fn rva(f: Step) -> u32 {
    u32::try_from(f as usize - std::ptr::addr_of!(BASE) as usize).unwrap()
}

#[repr(C)]
struct Ledger {
    #[cfg(second)]
    audit: u64,
    available: i32,
    reserved: i32,
    amount: i32,
    hits: Vec<u32>,
    entries: u32,
    displayed: i32,
}

#[inline(never)]
fn deposit(l: &mut Ledger) {
    l.hits.push(rva(deposit));
    l.available += l.amount;
}

#[inline(never)]
fn withdraw(l: &mut Ledger) {
    l.hits.push(rva(withdraw));
    l.available -= l.amount;
}

#[inline(never)]
fn reserve(l: &mut Ledger) {
    l.hits.push(rva(reserve));
    l.available -= l.amount;
    l.reserved += l.amount;
}

#[inline(never)]
fn release(l: &mut Ledger) {
    l.hits.push(rva(release));
    l.reserved -= l.amount;
    l.available += l.amount;
}

#[inline(never)]
fn journal(l: &mut Ledger) {
    l.hits.push(rva(journal));
    l.entries += 1;
}

#[cfg(second)]
#[inline(never)]
fn audit(l: &mut Ledger) {
    l.hits.push(rva(audit));
    l.audit = (l.available as u64).rotate_left(17) ^ l.reserved as u64;
}

#[inline(never)]
fn refresh(l: &mut Ledger) {
    l.hits.push(rva(refresh));
    l.displayed = l.available + l.reserved;
}

fn main() {
    // Kept out of ordinary trial output. This key uses source identities,
    // independently of which functions rank highest in the recordings.
    if std::env::args().nth(1).as_deref() == Some("oracle") {
        for step in [deposit as Step, withdraw, reserve, release] {
            println!("{}", rva(step));
        }
        return;
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let action = fields.next().unwrap();
        let mut l = Ledger {
            #[cfg(second)]
            audit: 0,
            available: fields.next().unwrap().parse().unwrap(),
            reserved: fields.next().unwrap().parse().unwrap(),
            amount: fields.next().unwrap().parse().unwrap(),
            hits: vec![],
            entries: 0,
            displayed: 0,
        };
        refresh(&mut l);
        let before = std::mem::take(&mut l.hits);
        match action {
            "deposit" => deposit(&mut l),
            "withdraw" => withdraw(&mut l),
            "reserve" => reserve(&mut l),
            "release" => release(&mut l),
            "preview" => (),
            _ => panic!("invalid transaction"),
        }
        if action != "preview" {
            journal(&mut l);
            #[cfg(second)]
            audit(&mut l);
        }
        refresh(&mut l);
        std::hint::black_box(&l);
        println!(
            "[{:?},{:?},{},{},{}]",
            before, l.hits, l.available, l.reserved, l.displayed
        );
    }
}
