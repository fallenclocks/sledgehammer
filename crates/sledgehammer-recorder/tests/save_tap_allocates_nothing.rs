//! The save tap runs inside every file open of the game, so what it does there may not
//! allocate. A test file of its own, because the counting allocator serves the whole process.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use sledgehammer_discover::lifecycle::EventKind;
use sledgehammer_io::files::OpenAccess;
use sledgehammer_recorder::os_events::{EventRing, SaveFolders};

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: Hands every call to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
        // SAFETY: The caller's own layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller's own pointer, which came from `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn classifying_and_noting_an_open_allocates_nothing() {
    let folders = SaveFolders::new([r"C:\Users\me\Saves"]);
    let ring = EventRing::new(8);
    let paths = [
        r"\\?\C:\Users\me\Saves\slot1.sav",
        r"C:\Games\media\hero.bin",
        "x",
    ]
    .map(|p| p.encode_utf16().collect::<Vec<u16>>());

    let before = ALLOCATIONS.with(Cell::get);
    let kinds = paths.each_ref().map(|p| {
        let kind = folders.classify(p, OpenAccess::READ_ONLY);
        ring.push(kind, 1, &[0x1000, 0x2000]);
        kind
    });
    let after = ALLOCATIONS.with(Cell::get);

    assert_eq!(kinds, [EventKind::Load, EventKind::Other, EventKind::Other]);
    assert_eq!(after - before, 0, "allocations on the game's thread");
}
