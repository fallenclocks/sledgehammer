//! The value scanner over buffers: ammo counting down, health as a float.

use sledgehammer_recorder::memscan::{BufferMemory, Filter, Memory, ScanError, Scanner, ValueType};

fn put_i32(m: &mut BufferMemory, addr: u64, v: i32) {
    for (base, bytes) in &mut m.regions {
        if addr >= *base && addr < *base + bytes.len() as u64 {
            let o = usize::try_from(addr - *base).unwrap();
            bytes[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

fn put_f32(m: &mut BufferMemory, addr: u64, v: f32) {
    put_i32(m, addr, i32::from_le_bytes(v.to_le_bytes()));
}

#[test]
fn ammo_is_found_by_counting_down() {
    let mut m = BufferMemory {
        regions: vec![(0x1000, vec![0; 0x4000]), (0x10_0000, vec![0; 0x2000])],
    };
    // Lots of sixes around; the ammo is at 0x10_0040.
    for a in (0x1000..0x5000).step_by(64) {
        put_i32(&mut m, a, 6);
    }
    put_i32(&mut m, 0x10_0040, 6);
    let mut s = Scanner::new(ValueType::I32, 0.0);
    assert_eq!(s.next(&m, Filter::Changed), Err(ScanError::NoScan));
    assert_eq!(s.first(&m, Filter::Decreased), Err(ScanError::NeedsBefore));
    let r = s.first(&m, Filter::Exact(6.0)).unwrap();
    assert_eq!(r.candidates, 257);
    assert!(!r.capped);
    // Fire once: the ammo drops to 5; a few decoys change in other ways.
    put_i32(&mut m, 0x10_0040, 5);
    put_i32(&mut m, 0x1000, 7);
    put_i32(&mut m, 0x1040, 5);
    let r = s.next(&m, Filter::Decreased).unwrap();
    assert_eq!(r.candidates, 2);
    put_i32(&mut m, 0x10_0040, 4);
    let r = s.next(&m, Filter::DecreasedBy(1.0)).unwrap();
    assert_eq!(r.candidates, 1);
    assert_eq!(s.candidates(0, 10)[0].addr, 0x10_0040);
    assert!((s.candidates(0, 10)[0].value - 4.0).abs() < 1e-9);
}

#[test]
fn health_is_found_by_range_then_decrease() {
    let mut m = BufferMemory {
        regions: vec![(0x2000, vec![0; 0x1000])],
    };
    put_f32(&mut m, 0x2100, 100.0); // health
    put_f32(&mut m, 0x2200, 50.0); // something steady
    put_f32(&mut m, 0x2300, 1e9); // out of range
    let mut s = Scanner::new(ValueType::F32, 0.001);
    let r = s.first(&m, Filter::Range(1.0, 1000.0)).unwrap();
    assert_eq!(r.candidates, 2);
    put_f32(&mut m, 0x2100, 72.5);
    assert_eq!(s.next(&m, Filter::Unchanged).unwrap().candidates, 1);
    // Start again: decreased finds the health.
    s.first(&m, Filter::Range(1.0, 1000.0)).unwrap();
    put_f32(&mut m, 0x2100, 60.0);
    assert_eq!(s.next(&m, Filter::Decreased).unwrap().candidates, 1);
    assert_eq!(s.candidates(0, 1)[0].addr, 0x2100);
}

#[test]
fn excluded_and_vanished_memory_is_skipped() {
    struct Shrinking(BufferMemory, bool);
    impl Memory for Shrinking {
        fn regions(&self) -> Vec<(u64, usize)> {
            self.0.regions()
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
            (!self.1 || addr + buf.len() as u64 <= 0x3000) && self.0.read(addr, buf)
        }
        fn exclude(&self) -> Vec<(u64, u64)> {
            vec![(0x5000, 0x5000 + 0x1000)]
        }
    }
    let mut m = Shrinking(
        BufferMemory {
            regions: vec![(0x2000, vec![0; 0x2000]), (0x5000, vec![0; 0x1000])],
        },
        false,
    );
    put_i32(&mut m.0, 0x2010, 9);
    put_i32(&mut m.0, 0x3010, 9);
    put_i32(&mut m.0, 0x5010, 9);
    let mut s = Scanner::new(ValueType::I32, 0.0);
    assert_eq!(s.first(&m, Filter::Exact(9.0)).unwrap().candidates, 2);
    m.1 = true; // 0x3000.. goes away
    let r = s.next(&m, Filter::Unchanged).unwrap();
    assert_eq!(r.candidates, 1);
    assert_eq!(r.unreadable, 1);
}
