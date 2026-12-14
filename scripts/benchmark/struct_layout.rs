//! Shared C-ABI struct layouts for the leak-free two-build benchmark.
//! Compile with `--cfg v2` for build v2; default is build v1.

#[repr(C)]
pub struct SubStats {
    #[cfg(v2)]
    pub pad: u64,
    pub crit_rate: f32,
    pub power: i32,
}

#[repr(C)]
pub struct Actor {
    #[cfg(v2)]
    pub header_pad: [u64; 2],
    pub health: i32,
    pub armor: f32,
    pub decoy_count: i32,
    pub _align_pad: u32,
    pub sub: *mut SubStats,
    pub vec4: [f32; 4],
    pub tail_pad: [u8; 0x4C],
    #[cfg(v2)]
    pub shift_pad: u64,
    pub mana: i32,
}

#[repr(C)]
pub struct Weather {
    pub wind: i32,
    pub _pad: [u32; 2],
    pub rain: f32,
}
