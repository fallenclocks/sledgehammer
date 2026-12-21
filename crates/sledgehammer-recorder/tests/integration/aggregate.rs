//! The platform-neutral parts: windows, keys, stack rebasing.

use sledgehammer_recorder::{rebase, Aggregator, KeyTracker};
use sledgehammer_trace::{Trace, TraceWriter};

#[test]
fn windows_count_each_function_once_per_sample() {
    let mut w = TraceWriter::new(Vec::new(), 100, "").unwrap();
    let mut agg = Aggregator::new(100);
    agg.add_stack(&[0x10, 0x20, 0x10]); // recursion counts once
    agg.add_stack(&[0x20]);
    agg.roll(50, &mut w).unwrap(); // window still open
    assert_eq!(agg.windows_written(), 0);
    agg.roll(120, &mut w).unwrap();
    assert_eq!(agg.windows_written(), 1);
    agg.add_stack(&[0x30]);
    agg.roll(470, &mut w).unwrap(); // a gap: the next window starts at 400
    agg.add_stack(&[0x40]);
    agg.flush(&mut w).unwrap();
    let t = Trace::read(&w.finish().unwrap()).unwrap();
    assert_eq!(t.windows.len(), 3);
    assert_eq!(t.windows[0].t, 0);
    assert_eq!(t.windows[0].samples, 2);
    assert_eq!(t.windows[0].hits, vec![(0x10, 1), (0x20, 2)]);
    // Leaf counts: only the innermost function of each sample.
    assert_eq!(t.windows[0].leaf, vec![(0x10, 1), (0x20, 1)]);
    assert_eq!(t.windows[1].t, 100);
    assert_eq!(t.windows[2].t, 400);
    assert_eq!(t.windows[2].hits, vec![(0x40, 1)]);
}

#[test]
fn keys_report_changes_only() {
    let mut k = KeyTracker::default();
    assert!(k.poll(|_| false).is_empty());
    assert_eq!(
        k.poll(|vk| vk == 0x20 || vk == 0x57),
        vec![(0x20, true), (0x57, true)]
    );
    assert!(k.poll(|vk| vk == 0x20 || vk == 0x57).is_empty());
    assert_eq!(k.poll(|vk| vk == 0x57), vec![(0x20, false)]);
    assert_eq!(k.release_all(), vec![(0x57, false)]);
    assert!(k.release_all().is_empty());
}

#[test]
fn rebase_moves_only_stack_pointers() {
    assert_eq!(rebase(0x1008, 0x1000, 0x100, 0x9000), 0x9008);
    assert_eq!(rebase(0x1100, 0x1000, 0x100, 0x9000), 0x1100);
    assert_eq!(rebase(0x0FFF, 0x1000, 0x100, 0x9000), 0x0FFF);
}
