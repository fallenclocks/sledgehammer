//! Known answers for the `iced-x86` enum positions that the address database hashes.
//!
//! Function fingerprints mix `Mnemonic`, `Register`, `MemorySize` and `OpKind` values
//! as their enum positions (`as u16`). A new `iced-x86` that inserts a variant shifts
//! those positions, and every fingerprint changes: two databases built with different
//! versions then silently stop matching. The dependency is pinned exactly in
//! `Cargo.toml`; this test fails first if the pin is moved without rebuilding the
//! fingerprints (or remapping these values).

use iced_x86::{Mnemonic, Register};

#[test]
fn iced_enum_positions_used_in_fingerprints_are_unchanged() {
    let printed = format!(
        "mov={} lea={} call={} ret={} jmp={} int3={} nop={} push={} xor={} \
         rax={} rcx={} rsp={} r8={} rip={} eax={}",
        Mnemonic::Mov as u16,
        Mnemonic::Lea as u16,
        Mnemonic::Call as u16,
        Mnemonic::Ret as u16,
        Mnemonic::Jmp as u16,
        Mnemonic::Int3 as u16,
        Mnemonic::Nop as u16,
        Mnemonic::Push as u16,
        Mnemonic::Xor as u16,
        Register::RAX as u16,
        Register::RCX as u16,
        Register::RSP as u16,
        Register::R8 as u16,
        Register::RIP as u16,
        Register::EAX as u16,
    );
    assert_eq!(
        printed,
        "mov=414 lea=374 call=59 ret=662 jmp=308 int3=1620 nop=465 push=640 xor=1518 \
         rax=53 rcx=54 rsp=57 r8=61 rip=70 eax=37"
    );
}
