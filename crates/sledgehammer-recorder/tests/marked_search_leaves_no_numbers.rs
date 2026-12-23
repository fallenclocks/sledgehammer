//! The search for a marked save looks through all of the game's memory, the recorder's own
//! included, so no freed block may still hold the numbers: the next search would find them,
//! all together, like an object of the game. A test file of its own, because the checking
//! allocator serves the whole process.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use sledgehammer_recorder::marked_save::{self, GameModule};
use sledgehammer_recorder::memscan::Memory;
use sledgehammer_recorder::protocol::Request;

const MONEY: u32 = 1_217_663;
const AMMO: u32 = 9_829;
/// Windows gives a block this large back at once, so nothing of it is left to find.
const LARGE: usize = 512 * 1024;

thread_local! {
    static CHECKING: Cell<bool> = const { Cell::new(false) };
    static LEFT: Cell<usize> = const { Cell::new(0) };
}

/// Whether eight aligned bytes hold one of the numbers in a form the search looks for.
fn holds_a_number(word: u64) -> bool {
    [MONEY, AMMO].iter().any(|n| {
        let halves = [word as u32, (word >> 32) as u32];
        #[allow(clippy::cast_precision_loss)]
        let single = (*n as f32).to_bits();
        halves.contains(n) || halves.contains(&single) || word == f64::from(*n).to_bits()
    })
}

struct Checking;

// SAFETY: Hands every call to the system allocator, and reads a block only before it is
// freed. Every block starts zeroed, so all of its bytes can be read.
unsafe impl GlobalAlloc for Checking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller's own layout.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if CHECKING.try_with(Cell::get).unwrap_or(false) && layout.size() < LARGE {
            let words = layout.size() / 8;
            // SAFETY: The block holds `words` whole words until it is freed below.
            let left = (0..words)
                .map(|i| unsafe { ptr.cast::<u64>().add(i).read_unaligned() })
                .filter(|word| holds_a_number(*word))
                .count();
            let _ = LEFT.try_with(|n| n.set(n.get() + left));
        }
        // SAFETY: The caller's own pointer, which came from `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static CHECKER: Checking = Checking;

/// One page of a game that holds both numbers.
struct Page([u8; 4096]);

impl Memory for Page {
    fn regions(&self) -> Vec<(u64, usize)> {
        vec![(0x1_0000, self.0.len())]
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let at = usize::try_from(addr - 0x1_0000).unwrap();
        self.0.get(at..at + buf.len()).is_some_and(|from| {
            buf.copy_from_slice(from);
            true
        })
    }
}

#[test]
fn what_a_search_frees_holds_none_of_the_numbers() {
    let mut page = Page([0; 4096]);
    page.0[0x100..0x104].copy_from_slice(&MONEY.to_le_bytes());
    page.0[0x200..0x204].copy_from_slice(&AMMO.to_le_bytes());
    let request = format!(
        r#"{{"cmd":"marked","marks":[{{"name":"money","value":"{MONEY}"}},{{"name":"ammo","value":"{AMMO}"}}]}}"#
    );

    CHECKING.set(true);
    let Request::Marked { marks } = serde_json::from_str(&request).unwrap() else {
        panic!("another request");
    };
    let (report, search) = marked_save::find(&page, &GameModule::default(), &marks).unwrap();
    let totals = [report.marks[0].total, report.marks[1].total];
    drop(serde_json::to_value(report).unwrap());
    page.0[0x100..0x104].copy_from_slice(&(MONEY - 1).to_le_bytes());
    let moved = marked_save::moved(&page, &search, "money").unwrap();
    let moved = (moved.len(), moved[0].addr);
    drop((marks, search));
    CHECKING.set(false);

    assert_eq!(totals, [1, 1]);
    assert_eq!(moved, (1, 0x1_0100));
    assert_eq!(LEFT.get(), 0, "freed words that still hold a number");
    // The check itself sees one.
    CHECKING.set(true);
    drop(std::hint::black_box(vec![u64::from(MONEY)]));
    CHECKING.set(false);
    assert_eq!(LEFT.get(), 1);
}
