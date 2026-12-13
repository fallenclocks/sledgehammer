//! Standalone synthetic registry. No discovery library, labels or answer key.
fn main() {
    // Fixed registration IDs are independent of the matcher under test. The
    // second column is an opaque handler token, not a callable address.
    let rows: [(u64, u32); 9] = [
        (0x75a9_57c6, 957),
        (0x2885_0be9, 708),
        (0x8c7a_3542, 667),
        (0x5f6f_30b0, 319),
        (0x4907_5bba, 884),
        (0x34ef_c48d, 575),
        (0x75d3_4735, 295),
        (0xab4b_284e, 412),
        (0xd8b5_e613, 123),
    ];
    println!("[");
    for (i, (id, handler)) in rows.into_iter().enumerate() {
        let prefix = if i == 0 { "" } else { "," };
        println!(r#"{prefix}{{"domain":"native","width":32,"id":{id},"handler":{handler}}}"#);
    }
    println!("]");
}
