//! Leak-free two-build structural discovery fixture.
//! Zero struct names, field names, or oracle strings may appear in this file.

#[path = "struct_layout.rs"]
mod layout;

use core::arch::x86_64::{_mm_add_ps, _mm_loadu_ps, _mm_storeu_ps};
use layout::{Actor, SubStats, Weather};

#[inline(never)]
extern "C" fn h02(x: f32) -> i32 {
    let mut v = x as i32;
    std::hint::black_box(&mut v);
    if v < 1 {
        1
    } else {
        v
    }
}

#[inline(never)]
extern "C" fn h01(dmg: f32, armor: f32) -> i32 {
    let net = dmg - armor * 0.5;
    h02(net)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f01(a: *mut Actor) -> i32 {
    if a.is_null() {
        return 0;
    }
    let mut anchor = 0i32;
    std::hint::black_box(&mut anchor);
    unsafe {
        let v = std::ptr::read_volatile(&(*a).health);
        let next = v.wrapping_add(1);
        std::ptr::write_volatile(&mut (*a).health, next);
        next
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f02(a: *mut Actor, d: i32) {
    if a.is_null() {
        return;
    }
    let mut anchor = d;
    std::hint::black_box(&mut anchor);
    unsafe {
        std::ptr::write_volatile(&mut (*a).mana, d);
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f03(a: *mut Actor, dmg: f32) {
    if a.is_null() {
        return;
    }
    unsafe {
        let armor = std::ptr::read_volatile(&(*a).armor);
        let reduced = h01(dmg, armor);
        std::ptr::write_volatile(&mut (*a).health, reduced);
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f04(a: *mut Actor) -> f32 {
    if a.is_null() {
        return 0.0;
    }
    let bonus = h01(1.5, 0.25);
    unsafe {
        let sub = std::ptr::read_volatile(&(*a).sub);
        if sub.is_null() {
            return 0.0;
        }
        let crit = std::ptr::read_volatile(&(*sub).crit_rate);
        let pwr = std::ptr::read_volatile(&(*sub).power);
        let updated = crit + (pwr.wrapping_add(bonus) as f32) * 0.01;
        std::ptr::write_volatile(&mut (*sub).crit_rate, updated);
        updated
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f05(a: *mut Actor, out: *mut [f32; 4]) {
    if a.is_null() || out.is_null() {
        return;
    }
    let mut anchor = 0i32;
    std::hint::black_box(&mut anchor);
    unsafe {
        let cur = _mm_loadu_ps((*a).vec4.as_ptr());
        let delta = _mm_loadu_ps((*out).as_ptr());
        let sum = _mm_add_ps(cur, delta);
        _mm_storeu_ps((*a).vec4.as_mut_ptr(), sum);
        _mm_storeu_ps((*out).as_mut_ptr(), sum);
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f06(a: *mut Actor) -> i32 {
    if a.is_null() {
        return 0;
    }
    let mut anchor = 0i32;
    std::hint::black_box(&mut anchor);
    unsafe {
        let v = std::ptr::read_volatile(&(*a).decoy_count);
        let next = v.wrapping_add(2);
        std::ptr::write_volatile(&mut (*a).decoy_count, next);
        next
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f07(w: *mut Weather) -> i32 {
    if w.is_null() {
        return 0;
    }
    let mut anchor = 0i32;
    std::hint::black_box(&mut anchor);
    unsafe {
        let v = std::ptr::read_volatile(&(*w).wind);
        let next = v.wrapping_add(3);
        std::ptr::write_volatile(&mut (*w).wind, next);
        next
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn f08(w: *mut Weather) -> f32 {
    if w.is_null() {
        return 0.0;
    }
    let mut anchor = 0i32;
    std::hint::black_box(&mut anchor);
    unsafe {
        let v = std::ptr::read_volatile(&(*w).rain);
        let next = v + 0.5;
        std::ptr::write_volatile(&mut (*w).rain, next);
        next
    }
}

fn main() {
    let mut sub = SubStats {
        #[cfg(v2)]
        pad: 0,
        crit_rate: 0.25,
        power: 10,
    };
    let mut actor = Actor {
        #[cfg(v2)]
        header_pad: [0; 2],
        health: 100,
        armor: 5.0,
        decoy_count: 1,
        _align_pad: 0,
        sub: &mut sub,
        vec4: [1.0, 2.0, 3.0, 4.0],
        tail_pad: [0; 0x4C],
        #[cfg(v2)]
        shift_pad: 0,
        mana: 50,
    };
    let mut weather = Weather {
        wind: 7,
        _pad: [0; 2],
        rain: 0.2,
    };
    let mut out_vec = [0.5f32; 4];
    std::hint::black_box(&mut sub);
    std::hint::black_box(&mut actor);
    std::hint::black_box(&mut weather);
    std::hint::black_box(&mut out_vec);

    let r1 = f01(&mut actor);
    f02(&mut actor, r1);
    f03(&mut actor, 12.0);
    let r4 = f04(&mut actor);
    f05(&mut actor, &mut out_vec);
    let r6 = f06(&mut actor);
    let r7 = f07(&mut weather);
    let r8 = f08(&mut weather);
    std::hint::black_box((r1, r4, r6, r7, r8, &actor, &weather, &sub, &out_vec));
}
