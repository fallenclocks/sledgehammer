//! Conservative Windows x64 argument tracking within one straight-line block.
use super::{
    plausible_hash32, EntryName, ImportUse, ImportUseKind, Registry, RegistryEntry, RegistryShape,
    StringUse, MIN_REGISTRY_ENTRIES,
};
use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::{PeImage, Rva};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// How control reached a candidate registrar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKind {
    /// Direct call.
    Call,
    /// Terminal jump leaving the caller's runtime range.
    Tail,
    /// A register held a candidate destination. Never promoted to a row.
    Indirect,
}

/// Why a transfer could not establish a registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Uncertainty {
    /// Multiple argument layouts have independent support.
    AmbiguousLayout,
    /// One or both incoming arguments are unknown at the transfer.
    MissingArgument,
    /// An indirect target needs independent corroboration.
    IndirectTarget,
}

/// Local evidence for one possible registration, not proof of execution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RegistrationSite {
    /// Enclosing function, when known.
    pub caller: Option<Rva>,
    /// Transfer instruction.
    pub site: Rva,
    /// Form of transfer.
    pub transfer: TransferKind,
    /// Called registrar, distinct from the registered function.
    pub registrar: Rva,
    /// Established key, if available.
    pub key: Option<EntryName>,
    /// Original key operand width in bits.
    pub width: Option<u8>,
    /// Instruction that defined the key.
    pub key_source: Option<Rva>,
    /// Instruction that defined the handler pointer.
    pub handler_source: Option<Rva>,
    /// Immediate registered target, which may itself be a wrapper.
    pub target: Option<Rva>,
    /// Unresolved candidates are excluded from registry rows.
    pub uncertainty: Option<Uncertainty>,
}

#[derive(Clone, Copy)]
enum Value {
    Data(u32),
    Hash(u64),
    Code(Rva),
}

#[derive(Clone, Copy)]
struct Load {
    value: Value,
    source: Rva,
    width: u8,
}

impl Load {
    fn key(self, strings: &HashMap<u32, &str>) -> Option<EntryName> {
        match self.value {
            Value::Data(r) => Some(EntryName::Text(strings.get(&r)?.to_string())),
            Value::Hash(h) => Some(EntryName::Hash(h)),
            Value::Code(_) => None,
        }
    }
    fn target(self) -> Option<Rva> {
        if let Value::Code(r) = self.value {
            Some(r)
        } else {
            None
        }
    }
}

const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];

#[derive(Default)]
struct Block {
    regs: HashMap<Register, Load>,
    stack: HashMap<u64, Load>,
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

impl Block {
    fn clear(&mut self) {
        self.regs.clear();
        self.stack.clear();
    }

    fn step(&mut self, i: &Instruction, lea: Option<Value>, factory: &mut InstructionInfoFactory) {
        let slot = (i.memory_base() == Register::RSP && i.memory_index() == Register::None)
            .then(|| i.memory_displacement64());
        let new = |value, width| Load {
            value,
            width,
            source: Rva(i.ip() as u32),
        };
        let load = match (i.mnemonic(), i.op1_kind()) {
            (Mnemonic::Lea, _) => lea.map(|v| new(v, 64)),
            (Mnemonic::Mov, OpKind::Immediate64) if i.immediate64() > u64::from(u32::MAX) => {
                Some(new(Value::Hash(i.immediate64()), 64))
            }
            (Mnemonic::Mov, OpKind::Immediate32 | OpKind::Immediate32to64)
                if plausible_hash32(i.immediate32()) =>
            {
                Some(new(Value::Hash(u64::from(i.immediate32())), 32))
            }
            (Mnemonic::Mov, OpKind::Register) => {
                self.regs.get(&i.op1_register().full_register()).copied()
            }
            (Mnemonic::Mov, OpKind::Memory) => slot.and_then(|s| self.stack.get(&s).copied()),
            _ => None,
        };
        let info = factory.info(i);
        for r in info.used_registers().iter().filter(|r| writes(r.access())) {
            let reg = r.register().full_register();
            self.regs.remove(&reg);
            if reg == Register::RSP {
                self.stack.clear();
            }
        }
        if info.used_memory().iter().any(|m| writes(m.access())) {
            // Conservatively forget older spills even for possibly aliasing stores.
            self.stack.clear();
            if let (Some(s), Some(v)) = (slot, load) {
                if i.op0_kind() == OpKind::Memory
                    && i.memory_size().size() * 8 >= usize::from(v.width)
                {
                    self.stack.insert(s, v);
                }
            }
        }
        if let Some(v) = load {
            let dest = i.op0_register();
            if dest.is_gpr()
                && dest.full_register() != Register::RSP
                && dest.size() * 8 >= usize::from(v.width)
            {
                self.regs.insert(dest.full_register(), v);
            }
        }
    }
}

struct Transfer {
    caller: Option<Rva>,
    site: Rva,
    kind: TransferKind,
    args: [Option<Load>; 4],
    /// A tail jump that ends a thunk with no unwind data: straight-line code from
    /// its first instruction to the jump. As certain as a direct call.
    thunk: bool,
}

/// Resolves a 6-byte `FF 25 <disp32>` (or 7-byte `48 FF 25 <disp32>`) import jump thunk
/// at `target` to its parsed IAT slot index in O(1) time.
fn import_thunk_slot(
    image: &PeImage<'_>,
    target: u32,
    iat_by_rva: &HashMap<u32, usize>,
) -> Option<usize> {
    let bytes = image.read(Rva(target), 6)?;
    let (disp_bytes, len) = if bytes[0] == 0xFF && bytes[1] == 0x25 {
        ([bytes[2], bytes[3], bytes[4], bytes[5]], 6i64)
    } else if bytes[0] == 0x48 && bytes[1] == 0xFF && bytes[2] == 0x25 {
        let full = image.read(Rva(target), 7)?;
        ([full[3], full[4], full[5], full[6]], 7i64)
    } else {
        return None;
    };
    let disp = i32::from_le_bytes(disp_bytes);
    let slot = i64::from(target)
        .checked_add(len)?
        .checked_add(i64::from(disp))?;
    let slot_rva = u32::try_from(slot).ok()?;
    iat_by_rva.get(&slot_rva).copied()
}

/// What the pass over one part of the code found, in address order.
#[derive(Default)]
struct Found {
    calls: BTreeMap<Rva, Vec<Transfer>>,
    uses: BTreeMap<u32, Vec<StringUse>>,
    import_uses: BTreeMap<usize, Vec<ImportUse>>,
    consumers: BTreeSet<u32>,
    bases: BTreeSet<u32>,
}

pub(super) fn scan(
    image: &PeImage<'_>,
    strings: &HashMap<u32, &str>,
    iat_by_rva: &HashMap<u32, usize>,
    uses: &mut BTreeMap<u32, Vec<StringUse>>,
    import_uses: &mut BTreeMap<usize, Vec<ImportUse>>,
    consumers: &mut BTreeSet<u32>,
    bases: &mut BTreeSet<u32>,
) -> (Vec<Registry>, Vec<RegistrationSite>) {
    let boundaries = crate::decode::branch_targets(image);
    let parts = crate::decode::in_parts(image, |part| {
        scan_part(image, part, &boundaries, strings, iat_by_rva)
    });
    let mut calls = BTreeMap::<Rva, Vec<Transfer>>::new();
    for part in parts {
        for (registrar, found) in part.calls {
            calls.entry(registrar).or_default().extend(found);
        }
        for (rva, found) in part.uses {
            uses.entry(rva).or_default().extend(found);
        }
        for (slot, found) in part.import_uses {
            import_uses.entry(slot).or_default().extend(found);
        }
        consumers.extend(part.consumers);
        bases.extend(part.bases);
    }
    classify(calls, strings)
}

fn scan_part(
    image: &PeImage<'_>,
    part: &crate::decode::Part<'_, '_>,
    boundaries: &HashSet<(Option<Rva>, u64)>,
    strings: &HashMap<u32, &str>,
    iat_by_rva: &HashMap<u32, usize>,
) -> Found {
    let mut found = Found::default();
    let Found {
        calls,
        uses,
        import_uses,
        consumers,
        bases,
    } = &mut found;
    let mut block = Block::default();
    let mut factory = InstructionInfoFactory::new();
    let mut previous = None;
    // Where the current straight-line block began, when it began right after a
    // terminator (ret, unconditional jmp, int3 padding) or a decoding gap: the
    // start of a function, as far as linear decoding can tell.
    let mut entry: Option<u64> = None;
    part.walk(|i, caller| {
        if previous != Some((i.ip(), caller)) {
            block.clear();
            entry = Some(i.ip());
        } else if boundaries.contains(&(caller, i.ip())) {
            block.clear();
            entry = None;
        }
        previous = Some((i.next_ip(), caller));
        let site = Rva(i.ip() as u32);
        let mut lea = None;
        if i.mnemonic() == Mnemonic::Lea && i.is_ip_rel_memory_operand() {
            if let Ok(t) = u32::try_from(i.ip_rel_memory_address()) {
                if image.is_code(u64::from(t)) {
                    lea = Some(Value::Code(Rva(t)));
                } else {
                    bases.insert(t);
                    lea = Some(Value::Data(t));
                    if strings.contains_key(&t) {
                        uses.entry(t).or_default().push(StringUse {
                            insn: site,
                            function: caller,
                        });
                    }
                }
            }
        } else if !iat_by_rva.is_empty() && i.is_ip_rel_memory_operand() {
            if let Some(&slot_idx) = u32::try_from(i.ip_rel_memory_address())
                .ok()
                .and_then(|t| iat_by_rva.get(&t))
            {
                let kind = match (i.mnemonic(), i.flow_control()) {
                    (Mnemonic::Call, FlowControl::IndirectCall) => Some(ImportUseKind::DirectCall),
                    (Mnemonic::Jmp, FlowControl::IndirectBranch) if caller.is_some() => {
                        Some(ImportUseKind::TailJump)
                    }
                    (Mnemonic::Mov, _) => Some(ImportUseKind::AddressLoad),
                    _ => None,
                };
                if let Some(kind) = kind {
                    import_uses.entry(slot_idx).or_default().push(ImportUse {
                        insn: site,
                        function: caller,
                        kind,
                    });
                }
            }
        }
        if i.flow_control() == FlowControl::Next {
            if lea.is_some()
                || i.mnemonic() == Mnemonic::Mov
                || !block.regs.is_empty()
                || !block.stack.is_empty()
            {
                block.step(i, lea, &mut factory);
            }
            return;
        }
        if matches!(i.mnemonic(), Mnemonic::Call | Mnemonic::Jmp) {
            if !iat_by_rva.is_empty() && i.op0_kind() == OpKind::NearBranch64 {
                if let Some(target) = u32::try_from(i.near_branch_target())
                    .ok()
                    .filter(|&t| image.is_code(u64::from(t)))
                {
                    if let Some(slot_idx) = import_thunk_slot(image, target, iat_by_rva) {
                        import_uses.entry(slot_idx).or_default().push(ImportUse {
                            insn: site,
                            function: caller,
                            kind: ImportUseKind::ThunkCall,
                        });
                    }
                }
            }
            let dest = match i.op0_kind() {
                OpKind::NearBranch64 => u32::try_from(i.near_branch_target()).ok().map(Rva),
                OpKind::Register => block.regs.get(&i.op0_register()).and_then(|v| v.target()),
                _ => None,
            };
            if let Some(registrar) = dest.filter(|r| image.is_code(u64::from(r.0))) {
                let tail = i.mnemonic() == Mnemonic::Jmp;
                let exits = || {
                    caller.is_some()
                        && image.runtime_function_for(site.0).is_some_and(|rf| {
                            i.next_ip() == u64::from(rf.end)
                                && !(rf.begin..rf.end).contains(&registrar.0)
                                && image.function_start(registrar.0) != caller
                        })
                };
                // MSVC's dynamic initializers (`static Registrar r("name", &fn);`) are
                // leaf thunks with no unwind data: argument setup, then `jmp` to the
                // registrar. Linear decoding sees them between runtime functions.
                let thunk = tail
                    && caller.is_none()
                    && image.runtime_function_for(site.0).is_none()
                    && entry.is_some_and(|e| e != i.ip());
                if !tail || thunk || exits() {
                    let kind = if i.op0_kind() == OpKind::Register {
                        TransferKind::Indirect
                    } else if tail {
                        TransferKind::Tail
                    } else {
                        TransferKind::Call
                    };
                    let args = ARGS.map(|r| block.regs.get(&r).copied());
                    // Only a base reaching a consumer supports a short table.
                    for arg in args.iter().flatten() {
                        if let Value::Data(base) = arg.value {
                            consumers.insert(base);
                        }
                    }
                    let caller = if thunk {
                        entry.and_then(|e| u32::try_from(e).ok()).map(Rva)
                    } else {
                        caller
                    };
                    calls.entry(registrar).or_default().push(Transfer {
                        caller,
                        site,
                        kind,
                        args,
                        thunk,
                    });
                }
            }
        }
        block.clear();
        // Only a terminator starts a new function; after a conditional branch or a
        // call the next instruction is still inside the same one.
        entry = matches!(
            i.flow_control(),
            FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::Interrupt
        )
        .then(|| i.next_ip());
    });
    found
}

fn classify(
    calls: BTreeMap<Rva, Vec<Transfer>>,
    strings: &HashMap<u32, &str>,
) -> (Vec<Registry>, Vec<RegistrationSite>) {
    let mut registries = Vec::new();
    let mut sites = Vec::new();
    for (registrar, group) in calls {
        if group.len() < MIN_REGISTRY_ENTRIES {
            continue;
        }
        // Learn positions independently per registrar. Neither jumps (other than
        // the last instruction of a thunk) nor duplicates can bootstrap a calling
        // convention.
        let mut evidence = BTreeMap::<(usize, usize), BTreeSet<EntryName>>::new();
        for c in group
            .iter()
            .filter(|c| c.kind == TransferKind::Call || c.thunk)
        {
            for (k, key) in c.args.iter().enumerate() {
                if let Some(name) = key.and_then(|v| v.key(strings)) {
                    for (h, handler) in c.args.iter().enumerate() {
                        if handler.and_then(Load::target).is_some() {
                            evidence.entry((k, h)).or_default().insert(name.clone());
                        }
                    }
                }
            }
        }
        let layouts: Vec<_> = evidence
            .into_iter()
            .filter_map(|(pair, keys)| (keys.len() >= MIN_REGISTRY_ENTRIES).then_some(pair))
            .collect();
        if layouts.is_empty() {
            continue;
        }
        let mut entries = Vec::new();
        for c in group {
            for &(k, h) in &layouts {
                let key = c.args[k].and_then(|v| v.key(strings));
                let target = c.args[h].and_then(Load::target);
                let uncertainty = if layouts.len() != 1 {
                    Some(Uncertainty::AmbiguousLayout)
                } else if c.kind == TransferKind::Indirect {
                    Some(Uncertainty::IndirectTarget)
                } else if let (Some(name), Some(target)) = (&key, target) {
                    entries.push(RegistryEntry {
                        name: name.clone(),
                        target,
                    });
                    None
                } else {
                    Some(Uncertainty::MissingArgument)
                };
                sites.push(RegistrationSite {
                    caller: c.caller,
                    site: c.site,
                    transfer: c.kind,
                    registrar,
                    width: key.as_ref().and(c.args[k]).map(|l| l.width),
                    key_source: key.as_ref().and(c.args[k]).map(|l| l.source),
                    handler_source: target.and(c.args[h]).map(|l| l.source),
                    key,
                    target,
                    uncertainty,
                });
            }
        }
        if !entries.is_empty() {
            registries.push(Registry {
                shape: RegistryShape::CallSites {
                    function: registrar,
                },
                entries,
            });
        }
    }
    sites.sort_unstable();
    sites.dedup();
    (registries, sites)
}
