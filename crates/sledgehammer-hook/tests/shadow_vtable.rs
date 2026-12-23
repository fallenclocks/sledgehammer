//! What a per-instance vtable hook must get right on objects the game still owns.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicPtr, Ordering};

use sledgehammer_hook::{
    HookErrorKind, InstanceShadowVtable, RdataVtableSlotGuard, VTABLE_META_SLOTS,
};

type Method = extern "C" fn() -> u64;

extern "C" fn one() -> u64 {
    1
}
extern "C" fn two() -> u64 {
    2
}
extern "C" fn three() -> u64 {
    3
}
extern "C" fn detour_a() -> u64 {
    100
}
extern "C" fn detour_b() -> u64 {
    200
}

/// The address of a method, as a vtable slot holds it.
fn addr(method: Method) -> usize {
    method as usize
}

/// A vtable as MSVC lays it out: the RTTI locator word, then the slots.
#[repr(C)]
struct Table {
    locator: usize,
    slots: [Method; 3],
}

static CLASS: Table = Table {
    locator: 0x00C0_FFEE,
    slots: [one, two, three],
};
static OTHER_CLASS: Table = Table {
    locator: 0x0BAD_CAFE,
    slots: [three, two, one],
};

fn slot0(table: &'static Table) -> *const usize {
    (&raw const table.slots).cast::<usize>()
}

/// An object: its first word is the vtable pointer.
struct Object(UnsafeCell<*const usize>);

impl Object {
    fn new(table: &'static Table) -> Self {
        Self(UnsafeCell::new(slot0(table)))
    }

    fn vptr_slot(&self) -> *mut *const usize {
        self.0.get()
    }

    #[allow(unsafe_code)]
    fn vptr(&self) -> *const usize {
        // SAFETY: The cell holds an aligned pointer that is only swapped atomically.
        unsafe { AtomicPtr::from_ptr(self.0.get().cast::<*mut usize>()) }
            .load(Ordering::Acquire)
            .cast_const()
    }

    #[allow(unsafe_code)]
    fn set_vptr(&self, table: &'static Table) {
        // SAFETY: As in `vptr`.
        unsafe { AtomicPtr::from_ptr(self.0.get().cast::<*mut usize>()) }
            .store(slot0(table).cast_mut(), Ordering::Release);
    }

    /// Virtual call through slot `index`, as compiled code does it.
    #[allow(unsafe_code)]
    fn call(&self, index: usize) -> u64 {
        // SAFETY: Every table in this test has three slots of type `Method`.
        let method = unsafe { self.vptr().add(index).cast::<Method>().read() };
        method()
    }

    /// The word `typeid` and `dynamic_cast` read: `vftable[-1]`.
    #[allow(unsafe_code)]
    fn locator(&self) -> usize {
        // SAFETY: Every table in this test, and every shadow of one, has the word in front.
        unsafe { self.vptr().sub(VTABLE_META_SLOTS).read() }
    }
}

#[allow(unsafe_code)]
#[test]
fn the_copy_keeps_the_rtti_word_in_front_of_slot_zero() {
    let object = Object::new(&CLASS);
    // SAFETY: `object` outlives the guard; `CLASS` has the meta word and three slots.
    let mut guard =
        unsafe { InstanceShadowVtable::install(object.vptr_slot(), 3, 1, addr(detour_a)) }.unwrap();
    assert_ne!(object.vptr(), slot0(&CLASS));
    assert_eq!(object.locator(), CLASS.locator, "typeid would read garbage");
    assert_eq!(
        (object.call(0), object.call(1), object.call(2)),
        (1, 100, 3)
    );
    assert_eq!(guard.original_fn(), addr(two));
    // SAFETY: `object` is still live.
    unsafe { guard.restore() }.unwrap();
    assert_eq!(object.vptr(), slot0(&CLASS));
    assert_eq!(object.call(1), 2);
}

#[allow(unsafe_code)]
#[test]
fn instances_hooked_the_same_way_share_one_copy() {
    let first = Object::new(&CLASS);
    let second = Object::new(&CLASS);
    // SAFETY: Both objects outlive their guards; `CLASS` has the meta word and three slots.
    let (a, b) = unsafe {
        (
            InstanceShadowVtable::install(first.vptr_slot(), 3, 0, addr(detour_b)).unwrap(),
            InstanceShadowVtable::install(second.vptr_slot(), 3, 0, addr(detour_b)).unwrap(),
        )
    };
    assert_eq!(a.shadow_vtable_ptr(), b.shadow_vtable_ptr());
    assert_eq!((first.call(0), second.call(0)), (200, 200));
    // Dropping one leaves the other hooked, and the copy stays readable afterwards.
    let copy = a.shadow_vtable_ptr();
    drop(a);
    assert_eq!((first.call(0), second.call(0)), (1, 200));
    drop(b);
    // SAFETY: Copies are never freed, so a late reader still finds the table.
    assert_eq!(unsafe { copy.read() }, addr(detour_b));
}

#[allow(unsafe_code)]
#[test]
fn restore_leaves_an_object_whose_vtable_pointer_changed() {
    let object = Object::new(&CLASS);
    // SAFETY: `object` outlives the guard; `CLASS` has the meta word and three slots.
    let mut guard =
        unsafe { InstanceShadowVtable::install(object.vptr_slot(), 3, 2, addr(detour_a)) }.unwrap();
    // The game destroyed the object and built another one in the same memory.
    object.set_vptr(&OTHER_CLASS);

    // SAFETY: The memory is still mapped.
    let err = unsafe { guard.restore() }.unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::PatchConflict);
    assert_eq!(
        object.vptr(),
        slot0(&OTHER_CLASS),
        "a live object was retyped"
    );
    assert_eq!(object.locator(), OTHER_CLASS.locator);
    // Asking again, and dropping the guard, change nothing.
    // SAFETY: The memory is still mapped.
    assert!(unsafe { guard.restore() }.is_err());
    drop(guard);
    assert_eq!(object.vptr(), slot0(&OTHER_CLASS));
}

#[allow(unsafe_code)]
#[test]
fn stacked_hooks_come_off_in_reverse_order_only() {
    let object = Object::new(&CLASS);
    // SAFETY: `object` outlives the guards; every table here has the meta word and three slots.
    let mut lower =
        unsafe { InstanceShadowVtable::install(object.vptr_slot(), 3, 0, addr(detour_a)) }.unwrap();
    // SAFETY: As above; the second hook copies the first hook's shadow.
    let mut upper =
        unsafe { InstanceShadowVtable::install(object.vptr_slot(), 3, 1, addr(detour_b)) }.unwrap();
    assert_eq!(
        (object.call(0), object.call(1), object.call(2)),
        (100, 200, 3)
    );
    assert_eq!(object.locator(), CLASS.locator);

    // Out of order: the lower hook is not on top, so it must not write.
    // SAFETY: `object` is still live.
    let err = unsafe { lower.restore() }.unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::PatchConflict);
    assert_eq!((object.call(0), object.call(1)), (100, 200));

    // In order: the upper hook first, then the lower one.
    // SAFETY: `object` is still live.
    unsafe { upper.restore() }.unwrap();
    assert_eq!((object.call(0), object.call(1)), (100, 2));
    // SAFETY: `object` is still live.
    unsafe { lower.restore() }.unwrap();
    assert_eq!(object.vptr(), slot0(&CLASS));
    assert_eq!((object.call(0), object.call(1)), (1, 2));
}

#[allow(unsafe_code)]
#[test]
fn a_copy_follows_hooks_that_came_and_went_in_the_original_table() {
    // A table of its own, which another mod patches in place.
    let table: &'static mut Table = Box::leak(Box::new(Table {
        locator: 0x0FAC_ADE5,
        slots: [one, two, three],
    }));
    let slot2 = (&raw mut table.slots[2]).cast::<usize>();
    let table: &'static Table = table;
    let hooked = |object: &Object| {
        // SAFETY: Every object outlives its guard; `table` has the meta word and three
        // slots.
        unsafe { InstanceShadowVtable::install(object.vptr_slot(), 3, 0, addr(detour_a)) }.unwrap()
    };

    let early = Object::new(table);
    let early_guard = hooked(&early);
    assert_eq!((early.call(0), early.call(2)), (100, 3));

    // Another mod hooks slot 2 for every object of the class.
    // SAFETY: `slot2` is a live slot of the leaked table.
    let mut other = unsafe { RdataVtableSlotGuard::install(slot2, 2, addr(detour_b)) }.unwrap();
    let during = Object::new(table);
    let during_guard = hooked(&during);
    assert_eq!(
        (during.call(0), during.call(2)),
        (100, 200),
        "an object hooked now must run the other mod's hook too"
    );

    // The other mod leaves, and its code may be unloaded.
    // SAFETY: As above.
    unsafe { other.restore() }.unwrap();
    let after = Object::new(table);
    let after_guard = hooked(&after);
    assert_eq!(
        (after.call(0), after.call(2)),
        (100, 3),
        "an object hooked now must not call the hook that is gone"
    );
    assert_eq!(
        after_guard.shadow_vtable_ptr(),
        early_guard.shadow_vtable_ptr(),
        "the table is as it was, so the first copy serves again"
    );
    drop((early_guard, during_guard, after_guard));
}
