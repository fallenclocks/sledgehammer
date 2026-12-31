//! Inert image shared by the synthetic field and behavior rehearsals.
use sledgehammer_scan::testing::{PeBuilder, SCN_CODE, SCN_DATA};

pub fn image(version: u8) -> Vec<u8> {
    let mut data = vec![0; 4096];
    data[0] = version;
    PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xc3; 512])
        .section(".data", SCN_DATA, data)
        .build_file()
}
