//! One straight-line transfer. Missing register and stack values mean unknown.
use super::{Access, Kind, State, Value};

use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

const MAX_SPILLS: usize = 32;
const MAX_PATH: usize = 4;

fn shifted(value: &Value, delta: i64) -> Option<Value> {
    let mut value = value.clone();
    match &mut value {
        Value::Pointer { offset, .. } => *offset = offset.checked_add(delta)?,
        Value::Constant(n) => *n = n.wrapping_add_signed(delta),
        Value::Scalar { .. } => return None,
    }
    Some(value)
}

// Only simple, full-width base + displacement expressions are tracked.
// In particular a missing index value cannot be treated as index zero.
fn displacement(i: &Instruction) -> Option<i64> {
    if i.memory_index() != Register::None
        || matches!(i.segment_prefix(), Register::FS | Register::GS)
    {
        return None;
    }
    Some(i.memory_displacement64() as i64)
}

pub(super) fn address(state: &State, i: &Instruction) -> Option<Value> {
    let base = state.regs.get(&i.memory_base())?;
    if !matches!(base, Value::Pointer { .. }) {
        return None;
    }
    shifted(base, displacement(i)?)
}

fn load(base: Option<Value>, width: u32, site: u32) -> Option<Value> {
    if width == 8 {
        if let Some(Value::Pointer {
            owner,
            mut path,
            offset,
            ..
        }) = base
        {
            if path.len() >= MAX_PATH {
                return None;
            }
            // This is a candidate path only. Width cannot prove a pointer.
            path.push(offset);
            return Some(Value::Pointer {
                owner,
                path,
                offset: 0,
                defined: site,
            });
        }
    }
    Some(Value::Scalar {
        width,
        defined: site,
    })
}

fn delta(i: &Instruction) -> Option<i64> {
    let n = i.try_immediate(1).ok()? as i64;
    match i.mnemonic() {
        Mnemonic::Add => Some(n),
        Mnemonic::Sub => n.checked_neg(),
        _ => None,
    }
}

fn adjust_stack(state: &State, i: &Instruction) -> Option<i64> {
    let rsp = state.rsp?;
    let change = match i.mnemonic() {
        Mnemonic::Pop if i.op0_register().full_register() == Register::RSP => return None,
        Mnemonic::Push | Mnemonic::Pop => i64::from(i.stack_pointer_increment()),
        Mnemonic::Lea if i.op0_register() == Register::RSP && i.memory_base() == Register::RSP => {
            displacement(i)?
        }
        _ if i.op0_register() == Register::RSP => delta(i)?,
        _ => return None,
    };
    rsp.checked_add(change)
}

// Evaluate before invalidating any destination. Never reuse the full
// pointer value through a narrow subregister copy.
fn assignment(state: &State, i: &Instruction, slot: Option<i64>, width: u32) -> Option<Value> {
    let site = i.ip() as u32;
    let dst = i.op0_register();
    let mut value = match i.mnemonic() {
        Mnemonic::Mov => match i.op1_kind() {
            OpKind::Register => state.regs.get(&i.op1_register()).cloned(),
            OpKind::Memory if i.memory_base() == Register::RSP => {
                let (size, v) = state.stack.get(&slot?)?;
                (*size == width).then(|| v.clone())
            }
            OpKind::Memory => load(address(state, i), width, site),
            _ => i.try_immediate(1).ok().map(Value::Constant),
        },
        Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd if i.op1_kind() == OpKind::Memory => {
            Some(Value::Scalar {
                width,
                defined: site,
            })
        }
        Mnemonic::Xor | Mnemonic::Sub if dst.is_gpr() && dst == i.op1_register() => {
            Some(Value::Constant(0))
        }
        Mnemonic::Lea => address(state, i),
        Mnemonic::Add | Mnemonic::Sub => shifted(state.regs.get(&dst)?, delta(i)?),
        _ => None,
    }?;
    if let Value::Pointer { defined, .. } = &mut value {
        if i.mnemonic() != Mnemonic::Mov {
            *defined = site;
        }
    }
    Some(value)
}

fn kind(access: OpAccess) -> Option<Kind> {
    match access {
        OpAccess::Read | OpAccess::CondRead => Some(Kind::Read),
        OpAccess::Write | OpAccess::CondWrite => Some(Kind::Write),
        OpAccess::ReadWrite | OpAccess::ReadCondWrite => Some(Kind::ReadWrite),
        _ => None,
    }
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

pub(super) fn step(
    state: &mut State,
    i: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<Access> {
    if i.mnemonic() == Mnemonic::Call {
        // Windows x64 nonvolatile GPRs. An opaque call can also modify a
        // local whose address escaped, so forget the spills.
        use Register::{R12, R13, R14, R15, RBP, RBX, RDI, RSI};
        state
            .regs
            .retain(|reg, _| matches!(*reg, RBX | RBP | RSI | RDI | R12 | R13 | R14 | R15));
        state.stack.clear();
        return None;
    }
    let info = info.info(i);
    let width = i.memory_size().size() as u32;
    let stack = i.memory_base() == Register::RSP;
    let slot = if stack {
        state
            .rsp
            .zip(displacement(i))
            .and_then(|(r, d)| r.checked_add(d))
    } else {
        None
    };
    let access = if !stack && width > 0 {
        (0..i.op_count())
            .find(|&n| i.op_kind(n) == OpKind::Memory)
            .and_then(|n| kind(info.op_access(n)))
            .map(|kind| Access {
                site: i.ip() as u32,
                kind,
                width,
                base: address(state, i),
            })
    } else {
        None
    };
    let value = assignment(state, i, slot, width);
    if info.used_memory().iter().any(|m| writes(m.access())) {
        if let Some(start) = slot.filter(|_| width > 0) {
            let end = start.saturating_add(i64::from(width));
            state
                .stack
                .retain(|&at, (size, _)| at >= end || at.saturating_add(i64::from(*size)) <= start);
            if i.mnemonic() == Mnemonic::Mov
                && i.op0_kind() == OpKind::Memory
                && state.stack.len() < MAX_SPILLS
            {
                if let Some(v) = &value {
                    state.stack.insert(start, (width, v.clone()));
                }
            }
        } else if access.as_ref().and_then(|a| a.base.as_ref()).is_none() {
            state.stack.clear();
        }
    }
    for r in info.used_registers().iter().filter(|r| writes(r.access())) {
        let reg = r.register().full_register();
        state.regs.remove(&reg);
        if reg == Register::RSP {
            state.rsp = adjust_stack(state, i);
            if let Some(rsp) = state.rsp {
                state.stack.retain(|&offset, _| offset >= rsp);
            } else {
                state.stack.clear();
            }
        }
    }
    let dst = i.op0_register();
    if let Some(v) = value {
        if dst.full_register() != Register::RSP
            && (dst.is_gpr64() || (dst.is_gpr32() && !matches!(v, Value::Pointer { .. })))
        {
            state.regs.insert(dst.full_register(), v);
        }
    }
    access
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions, Register::RCX};

    fn run(bytes: &[u8]) -> (State, Vec<Access>) {
        let mut state = State {
            regs: [(
                RCX,
                Value::Pointer {
                    owner: 7,
                    path: vec![],
                    offset: 0,
                    defined: 0,
                },
            )]
            .into(),
            stack: Default::default(),
            rsp: Some(0),
        };
        let mut factory = InstructionInfoFactory::new();
        let mut accesses = Vec::new();
        for instruction in Decoder::with_ip(64, bytes, 0x100, DecoderOptions::NONE) {
            assert!(!instruction.is_invalid());
            if let Some(a) = step(&mut state, &instruction, &mut factory) {
                accesses.push(a);
            }
        }
        (state, accesses)
    }

    #[test]
    fn adjusted_receiver_and_nested_access_preserve_definitions() {
        let (state, sites) = run(&[
            0x48, 0x8d, 0x51, 0xf0, // lea rdx,[rcx-16]
            0x48, 0x8b, 0x42, 0x20, // mov rax,[rdx+32]
            0x0f, 0xb6, 0x48, 0x03, // movzx ecx,byte [rax+3]
            0x83, 0x40, 0x04, 0x01, // add dword [rax+4],1
        ]);
        assert_eq!(sites.len(), 3);
        assert!(matches!(
            sites[0].base,
            Some(Value::Pointer {
                owner: 7,
                offset: 16,
                defined: 0x100,
                ..
            })
        ));
        assert!(
            matches!(sites[1].base,Some(Value::Pointer{ref path,offset:3,defined:0x104,..}) if path==&[16])
        );
        assert!(matches!(
            state.regs[&RCX],
            Value::Scalar {
                width: 1,
                defined: 0x108
            }
        ));
        assert_eq!(sites[2].kind, Kind::ReadWrite);
        assert_eq!(sites[2].width, 4);
    }

    #[test]
    fn stack_adjustment_and_partial_overwrite() {
        let (_, sites) = run(&[
            0x48, 0x83, 0xec, 0x20, // sub rsp,32
            0x48, 0x89, 0x4c, 0x24, 0x10, // mov [rsp+16],rcx
            0x48, 0x83, 0xc4, 0x08, // add rsp,8
            0x48, 0x8b, 0x54, 0x24, 0x08, // mov rdx,[rsp+8]
            0x89, 0x42, 0x04, // mov [rdx+4],eax
            0xc6, 0x44, 0x24, 0x0a, 0x01, // mov byte [rsp+10],1
            0x48, 0x8b, 0x54, 0x24, 0x08, // mov rdx,[rsp+8]
            0x89, 0x42, 0x04,
        ]);
        assert_eq!(sites.len(), 2);
        assert!(matches!(
            sites[0].base,
            Some(Value::Pointer { offset: 4, .. })
        ));
        assert!(sites[1].base.is_none());
    }

    #[test]
    fn call_clobbers_and_subregister_writes_drop_pointer_facts() {
        let (_, sites) = run(&[
            0x48, 0x89, 0xcb, // mov rbx,rcx
            0xff, 0xd0, // call rax
            0x8b, 0x41, 0x04, // mov eax,[rcx+4]
            0x8b, 0x43, 0x04, // mov eax,[rbx+4]
            0xb3, 0x01, // mov bl,1
            0x8b, 0x43, 0x04,
        ]);
        assert_eq!(sites.len(), 3);
        assert!(sites[0].base.is_none());
        assert!(matches!(
            sites[1].base,
            Some(Value::Pointer { offset: 4, .. })
        ));
        assert!(sites[2].base.is_none());
    }

    #[test]
    fn wide_store_preserves_separate_narrow_accesses() {
        let (_, sites) = run(&[
            0x8b, 0x41, 0x08, // mov eax,[rcx+8]
            0x8b, 0x51, 0x0c, // mov edx,[rcx+12]
            0x66, 0x0f, 0xef, 0xc0, // pxor xmm0,xmm0
            0xf3, 0x0f, 0x7f, 0x41, 0x08, // movdqu [rcx+8],xmm0
        ]);
        assert_eq!(sites.len(), 3);
        for (site, (offset, width)) in sites.iter().zip([(8, 4), (12, 4), (8, 16)]) {
            assert!(matches!(site.base,Some(Value::Pointer{offset:o,..}) if o==offset));
            assert_eq!(site.width, width);
        }
        assert_eq!(sites[2].kind, Kind::Write);
    }

    #[test]
    fn paths_and_spills_are_bounded_and_unknown_index_is_not_zero() {
        let mut bytes = Vec::new();
        for n in 0i32..40 {
            bytes.extend_from_slice(&[0x48, 0x89, 0x8c, 0x24]); // mov [rsp+n*8],rcx
            bytes.extend_from_slice(&(n * 8).to_le_bytes());
        }
        bytes.extend_from_slice(&[0x8b, 0x04, 0x91]); // mov eax,[rcx+rdx*4]
        for _ in 0..6 {
            bytes.extend_from_slice(&[0x48, 0x8b, 0x09]);
        } // mov rcx,[rcx]
        let (state, sites) = run(&bytes);
        assert_eq!(state.stack.len(), 32);
        assert_eq!(sites.len(), 7);
        assert!(sites[0].base.is_none());
        assert!(matches!(sites[5].base,Some(Value::Pointer{ref path,..}) if path.len()==4));
        assert!(sites[6].base.is_none());
    }

    #[test]
    fn unknown_stack_assignment_invalidates_spills() {
        let (state, _) = run(&[0x48, 0x89, 0x4c, 0x24, 8, 0x5c]); // spill rcx; pop rsp
        assert!(state.rsp.is_none());
        assert!(state.stack.is_empty());
    }
}
