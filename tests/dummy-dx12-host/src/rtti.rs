//! `--mode rtti`: walks MSVC x64 RTTI for the fixture classes in
//! `cpp/rtti_classes.cpp` and checks the locator, type names, offsets and hierarchy.
//! It proves the fixture really carries RTTI, for the RTTI scanners to test against.

#![allow(unsafe_code)]

#[cfg(sh_rtti_fixture)]
extern "C" {
    fn sh_dummy_rtti_object(which: i32) -> *const core::ffi::c_void;
    fn sh_dummy_rtti_kind(which: i32) -> i32;
}

/// What the walk found for one object.
#[cfg(sh_rtti_fixture)]
#[derive(Debug, PartialEq, Eq)]
pub struct RttiInfo {
    /// Decorated type name, such as `.?AVDummyCar@@`.
    pub type_name: String,
    /// The locator's offset of this vtable's subobject in the complete object.
    pub offset: u32,
    /// Classes in the hierarchy, the class itself included.
    pub num_base_classes: u32,
    /// Hierarchy attributes (bit 0: multiple inheritance, bit 1: virtual).
    pub attributes: u32,
}

/// Reads the RTTI behind an object's first vtable pointer.
///
/// # Safety
///
/// `obj` must point to a live polymorphic object compiled by MSVC for x64 with RTTI.
#[cfg(sh_rtti_fixture)]
unsafe fn walk(obj: *const core::ffi::c_void) -> Result<RttiInfo, String> {
    // SAFETY: MSVC lays out x64 RTTI as below; the caller guarantees `obj` is such
    // an object, so every pointer read in this block is valid.
    unsafe {
        let vtable = *(obj as *const *const usize);
        let col = *vtable.sub(1) as *const u8;
        let rd32 = |p: *const u8, off: usize| (p.add(off) as *const u32).read_unaligned();
        let signature = rd32(col, 0);
        if signature != 1 {
            return Err(format!("locator signature {signature}, expected 1 (x64)"));
        }
        let offset = rd32(col, 4);
        let td_rva = rd32(col, 12) as usize;
        let chd_rva = rd32(col, 16) as usize;
        let self_rva = rd32(col, 20) as usize;
        let image_base = (col as usize).wrapping_sub(self_rva) as *const u8;
        let td = image_base.add(td_rva);
        let name = core::ffi::CStr::from_ptr(td.add(16) as *const core::ffi::c_char)
            .to_string_lossy()
            .into_owned();
        let chd = image_base.add(chd_rva);
        Ok(RttiInfo {
            type_name: name,
            offset,
            attributes: rd32(chd, 4),
            num_base_classes: rd32(chd, 8),
        })
    }
}

/// Runs the RTTI checks.
#[cfg(sh_rtti_fixture)]
pub fn run() -> Result<(), String> {
    let expected = [
        (0, ".?AVDummyPlayer@@", 2, 2),
        (1, ".?AVDummyVehicle@@", 3, 2),
        (2, ".?AVDummyCar@@", 4, 4),
    ];
    for (which, name, kind, bases) in expected {
        // SAFETY: The fixture returns a pointer to a static object for 0..=3.
        let info = unsafe { walk(sh_dummy_rtti_object(which)) }?;
        // SAFETY: Plain C function from the fixture.
        let got_kind = unsafe { sh_dummy_rtti_kind(which) };
        println!("dummy-dx12-host: rtti object {which}: {info:?} kind={got_kind}");
        if info.type_name != name || info.offset != 0 || info.num_base_classes != bases {
            return Err(format!(
                "object {which}: expected {name} with {bases} classes, got {info:?}"
            ));
        }
        if got_kind != kind {
            return Err(format!(
                "object {which}: virtual kind() returned {got_kind}, expected {kind}"
            ));
        }
    }
    let car = expected[2].0;
    // SAFETY: As above.
    let (car_ptr, drive_ptr) = unsafe { (sh_dummy_rtti_object(car), sh_dummy_rtti_object(3)) };
    // SAFETY: Object 3 is the car's DummyDriveable subobject.
    let second = unsafe { walk(drive_ptr) }?;
    let delta = (drive_ptr as usize).wrapping_sub(car_ptr as usize) as u32;
    println!("dummy-dx12-host: rtti car second vtable: {second:?} subobject delta={delta}");
    if second.type_name != ".?AVDummyCar@@" || second.offset == 0 || second.offset != delta {
        return Err(format!(
            "car's second vtable: expected DummyCar at offset {delta}, got {second:?}"
        ));
    }
    if second.attributes & 1 == 0 {
        return Err(format!(
            "DummyCar hierarchy not marked multiple-inheritance: {second:?}"
        ));
    }
    println!("dummy-dx12-host: rtti ok");
    Ok(())
}

/// The RTTI fixture is only built with MSVC on Windows.
#[cfg(not(sh_rtti_fixture))]
pub fn run() -> Result<(), String> {
    Err("this build has no RTTI fixture (needs an MSVC build on Windows)".into())
}
