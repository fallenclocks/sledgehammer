//! Bounded field-access hypotheses for one offline function and optional direct helpers.
//! Argument identities are supplied by the caller. Even a unanimous result is
//! static evidence only, never a verified object type, layout or binding.
use crate::cfg::{Exit, Graph};
use iced_x86::{FlowControl, InstructionInfoFactory, OpKind, Register};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

mod transfer;

const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Value {
    Pointer {
        owner: u32,
        path: Vec<i64>,
        offset: i64,
        defined: u32,
    },
    Constant(u64),
    Scalar {
        width: u32,
        defined: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    regs: BTreeMap<Register, Value>,
    stack: BTreeMap<i64, (u32, Value)>,
    rsp: Option<i64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            regs: BTreeMap::new(),
            stack: BTreeMap::new(),
            rsp: Some(0),
        }
    }
}

#[derive(Debug)]
struct Access {
    site: u32,
    kind: Kind,
    width: u32,
    base: Option<Value>,
}

/// Direction of an observed memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Read from memory.
    Read,
    /// Write to memory.
    Write,
    /// Read and modify memory in one instruction.
    ReadWrite,
    /// Address computation only, with zero bytes accessed.
    Address,
}

/// Caller-scoped field hypothesis. No type is inferred from the width.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Field {
    /// Opaque candidate identity from an argument, not a verified receiver.
    pub owner: u32,
    /// Possible pointer-sized dereferences, starting at the argument.
    pub path: Vec<i64>,
    /// Final signed byte displacement.
    pub offset: i64,
}

/// Distinct paths to a single instruction, grouped by the calling site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Site {
    /// Direct call instruction for helper observations.
    pub via: Option<u32>,
    /// Memory instruction RVA.
    pub site: u32,
    /// Access direction.
    pub kind: Kind,
    /// Access size in bytes, not the size of the containing object.
    pub width: u32,
    /// Agreed candidate only when all explored paths agree and analysis completed.
    pub field: Option<Field>,
    /// All observed hypotheses, including those at incomplete sites.
    pub alternatives: BTreeSet<Field>,
    /// Argument entry or defining instructions contributing to this site.
    pub definitions: BTreeSet<u32>,
    /// At least one path did not establish an owner.
    pub unknown: bool,
}

/// Why analysis cannot establish a unique field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    /// A local successor could not be followed.
    Unresolved,
    /// Unreadable bytes or a missing continuation.
    Gap,
    /// Too many distinct incoming states at a block.
    BlockLimit,
    /// Combined instruction budget reached.
    InstructionLimit,
    /// Too many helper contexts.
    ContextLimit,
    /// Recursive helper or call back into the caller.
    Recursion,
    /// A direct call or tail jump whose target was not supplied as a helper,
    /// or a call inside a helper (only one hop is followed). Its effects are
    /// unknown, so the report is not complete.
    Unfollowed,
}

/// Bounds for one query, including helper analysis.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum distinct states per block, capped at 32.
    pub states_per_block: usize,
    /// Total instruction visits including cached observations replayed, capped at 65,536.
    pub instructions: usize,
    /// Maximum cached one-hop contexts, capped at 64.
    pub contexts: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            states_per_block: 8,
            instructions: 16384,
            contexts: 16,
        }
    }
}

/// Ordered local evidence, including incomplete results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// All observed accesses.
    pub sites: Vec<Site>,
    /// Nonempty when no site should be considered resolved.
    pub issues: BTreeSet<Issue>,
}

type Arguments = [Option<Value>; 4];
type Context = (u32, Arguments);

#[derive(Default)]
struct Analysis {
    issues: BTreeSet<Issue>,
    sites: BTreeMap<(Option<u32>, u32, Kind, u32), Site>,
}

impl Analysis {
    fn record(&mut self, via: Option<u32>, access: &Access) {
        let Access {
            site, kind, width, ..
        } = *access;
        let summary = self
            .sites
            .entry((via, site, kind, width))
            .or_insert_with(|| Site {
                via,
                site,
                kind,
                width,
                field: None,
                alternatives: BTreeSet::new(),
                definitions: BTreeSet::new(),
                unknown: false,
            });
        if let Some(Value::Pointer {
            owner,
            path,
            offset,
            defined,
        }) = &access.base
        {
            summary.alternatives.insert(Field {
                owner: *owner,
                path: path.clone(),
                offset: *offset,
            });
            summary.definitions.insert(*defined);
        } else {
            summary.unknown = true;
        }
    }

    fn finish(self) -> Report {
        let mut sites = Vec::new();
        for mut site in self.sites.into_values() {
            if self.issues.is_empty() && !site.unknown && site.alternatives.len() == 1 {
                site.field = site.alternatives.first().cloned();
            }
            sites.push(site);
        }
        Report {
            sites,
            issues: self.issues,
        }
    }
}

#[derive(Default)]
struct Observations {
    accesses: Vec<Access>,
    calls: BTreeSet<(u32, Context)>,
    virtual_calls: BTreeSet<VirtualCallSite>,
}

/// One typed parameter forwarded directly to a direct callee or tail jump.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct DirectArgFlow {
    /// Call or tail-jump instruction RVA.
    pub site_rva: u32,
    /// Direct target function RVA.
    pub callee_rva: u32,
    /// Callee argument slot (`0=RCX, 1=RDX, 2=R8, 3=R9`).
    pub callee_arg: u32,
    /// Caller parameter identity passed in `args` that reached `callee_arg` unmodified.
    pub owner: u32,
}

/// One indirect virtual call through an object's vtable pointer (`[obj + vtable_offset]->slots[slot]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct VirtualCallSite {
    /// Indirect call or tail-jump instruction RVA.
    pub site_rva: u32,
    /// Caller parameter identity of the receiver object.
    pub owner: u32,
    /// Byte offset of the vtable pointer inside the receiver object (`0` for primary vtable).
    pub vtable_offset: u32,
    /// Zero-based vtable slot index (`byte_offset / 8`).
    pub slot: u32,
}

/// Summary of direct typed-argument call flows and typed virtual dispatch sites in one function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TypedCallsReport {
    /// Direct call or tail-jump sites passing a tracked pointer parameter unmodified.
    pub direct_calls: Vec<DirectArgFlow>,
    /// Indirect calls through `[owner + vtable_offset]->vtable[slot]`.
    pub virtual_calls: Vec<VirtualCallSite>,
    /// Non-empty if analysis hit an unresolved branch, gap, or budget cap.
    pub issues: BTreeSet<Issue>,
}

// Keep a bounded set of distinct states instead of overwriting a join with
// the last incoming path. Canonical worklist order also fixes budget behavior.
fn walk(
    graph: &Graph,
    args: Arguments,
    limits: &mut Limits,
    issues: &mut BTreeSet<Issue>,
    include_addresses: bool,
) -> Observations {
    let entry = State {
        regs: ARGS
            .into_iter()
            .zip(args)
            .filter_map(|(r, v)| v.map(|v| (r, v)))
            .collect(),
        ..State::default()
    };
    let mut pending = BTreeSet::from([(graph.entry, entry)]);
    let mut seen = BTreeMap::<u32, BTreeSet<State>>::new();
    let mut info = InstructionInfoFactory::new();
    let mut result = Observations::default();
    while let Some((start, mut state)) = pending.pop_first() {
        let incoming = seen.entry(start).or_default();
        if incoming.contains(&state) {
            continue;
        }
        if incoming.len() >= limits.states_per_block.min(32) {
            issues.insert(Issue::BlockLimit);
            // Widen all bindings at this join once, then stop accepting changes.
            if incoming.len() > limits.states_per_block.min(32) {
                continue;
            }
            state = State {
                rsp: None,
                ..State::default()
            };
            if incoming.contains(&state) {
                continue;
            }
        }
        incoming.insert(state.clone());
        let Some(block) = graph.blocks.get(&start) else {
            issues.insert(Issue::Gap);
            continue;
        };
        match block.exit {
            Exit::Gap => {
                issues.insert(Issue::Gap);
            }
            Exit::Unresolved | Exit::Call(None) => {
                issues.insert(Issue::Unresolved);
            }
            Exit::Call(_) if block.successors.is_empty() => {
                issues.insert(Issue::Gap);
            }
            _ => {}
        }
        for (idx, i) in block.instructions.iter().enumerate() {
            if limits.instructions == 0 {
                issues.insert(Issue::InstructionLimit);
                return result;
            }
            limits.instructions -= 1;
            if idx + 1 == block.instructions.len() {
                // A tail jump hands the same argument registers to its target.
                if let Exit::Call(Some(target)) | Exit::Tail(target) = block.exit {
                    result.calls.insert((
                        i.ip() as u32,
                        (target, ARGS.map(|r| state.regs.get(&r).cloned())),
                    ));
                } else if matches!(
                    i.flow_control(),
                    FlowControl::IndirectCall | FlowControl::IndirectBranch
                ) {
                    if let Some(vcall) = classify_virtual_call(&state, i) {
                        result.virtual_calls.insert(vcall);
                    }
                }
            }
            if include_addresses
                && i.mnemonic() == iced_x86::Mnemonic::Lea
                && i.memory_base() != Register::RSP
            {
                result.accesses.push(Access {
                    site: i.ip() as u32,
                    kind: Kind::Address,
                    width: 0,
                    base: transfer::address(&state, i),
                });
            }
            if let Some(access) = transfer::step(&mut state, i, &mut info) {
                result.accesses.push(access);
            }
        }
        for &next in &block.successors {
            pending.insert((next, state.clone()));
        }
    }
    result
}

/// Analyze one validated graph. Argument positions are RCX, RDX, R8, R9.
/// Pass no identity for parameters with unknown roles.
#[must_use]
pub fn analyze(graph: &Graph, args: [Option<u32>; 4], limits: Limits) -> Report {
    analyze_with_helpers(graph, args, &BTreeMap::new(), limits)
}

/// Analyze direct calls into explicitly supplied same-module helpers, one level
/// deep. The cache is query-local and keyed by target and actual argument facts.
#[must_use]
pub fn analyze_with_helpers(
    graph: &Graph,
    args: [Option<u32>; 4],
    helpers: &BTreeMap<u32, Graph>,
    limits: Limits,
) -> Report {
    analyze_inner(graph, args, helpers, limits, false)
}

pub(crate) fn analyze_inner(
    graph: &Graph,
    args: [Option<u32>; 4],
    helpers: &BTreeMap<u32, Graph>,
    mut limits: Limits,
    include_addresses: bool,
) -> Report {
    limits.instructions = limits.instructions.min(65536);
    let args = args.map(|arg| {
        arg.map(|owner| Value::Pointer {
            owner,
            path: vec![],
            offset: 0,
            defined: graph.entry,
        })
    });
    let mut analysis = Analysis::default();
    let root = walk(
        graph,
        args,
        &mut limits,
        &mut analysis.issues,
        include_addresses,
    );
    for access in &root.accesses {
        analysis.record(None, access);
    }
    let mut cache = BTreeMap::<Context, Observations>::new();
    for (via, context) in root.calls {
        let target = context.0;
        if target == graph.entry {
            analysis.issues.insert(Issue::Recursion);
            continue;
        }
        let Some(helper) = helpers.get(&target) else {
            analysis.issues.insert(Issue::Unfollowed);
            continue;
        };
        if helper.entry != target {
            analysis.issues.insert(Issue::Unresolved);
            continue;
        }
        if let Some(previous) = cache.get(&context) {
            // A small helper can have many callers. Bound the total number
            // of replayed observations as well as the cost of decoding.
            let cost = previous.accesses.len() + previous.calls.len();
            let Some(remaining) = limits.instructions.checked_sub(cost) else {
                analysis.issues.insert(Issue::InstructionLimit);
                break;
            };
            limits.instructions = remaining;
        } else if cache.len() >= limits.contexts.min(64) {
            analysis.issues.insert(Issue::ContextLimit);
            break;
        }
        let facts = cache.entry(context.clone()).or_insert_with(|| {
            walk(
                helper,
                context.1,
                &mut limits,
                &mut analysis.issues,
                include_addresses,
            )
        });
        if facts
            .calls
            .iter()
            .any(|(_, (callee, _))| *callee == target || *callee == graph.entry)
        {
            analysis.issues.insert(Issue::Recursion);
        } else if !facts.calls.is_empty() {
            analysis.issues.insert(Issue::Unfollowed);
        }
        for access in &facts.accesses {
            analysis.record(Some(via), access);
        }
    }
    analysis.finish()
}

fn classify_virtual_call(state: &State, insn: &iced_x86::Instruction) -> Option<VirtualCallSite> {
    let site_rva = insn.ip() as u32;
    match insn.op0_kind() {
        // `call qword ptr [rax + slot*8]` where `rax` was loaded from `[this + vtable_off]`.
        OpKind::Memory => {
            if let Some(Value::Pointer {
                owner,
                path,
                offset,
                ..
            }) = transfer::address(state, insn)
            {
                if path.len() == 1 && path[0] >= 0 && offset >= 0 && offset % 8 == 0 {
                    let vtable_offset = u32::try_from(path[0]).ok()?;
                    let slot = u32::try_from(offset / 8).ok()?;
                    return Some(VirtualCallSite {
                        site_rva,
                        owner,
                        vtable_offset,
                        slot,
                    });
                }
            }
            None
        }
        // `mov rax, [vptr + slot*8]; call rax` where `vptr` was loaded from `[this + vtable_off]`.
        OpKind::Register => {
            if let Some(Value::Pointer {
                owner,
                path,
                offset: 0,
                ..
            }) = state.regs.get(&insn.op0_register())
            {
                if path.len() == 2 && path[0] >= 0 && path[1] >= 0 && path[1] % 8 == 0 {
                    let vtable_offset = u32::try_from(path[0]).ok()?;
                    let slot = u32::try_from(path[1] / 8).ok()?;
                    return Some(VirtualCallSite {
                        site_rva,
                        owner: *owner,
                        vtable_offset,
                        slot,
                    });
                }
            }
            None
        }
        _ => None,
    }
}

/// Walks one function CFG with caller-supplied pointer argument identities (`RCX`, `RDX`,
/// `R8`, `R9`) and collects:
/// 1. Direct calls / tail jumps forwarding a tracked parameter unmodified into a callee slot,
/// 2. Indirect virtual calls `[this + vtable_offset]->slots[slot]`.
#[must_use]
pub fn collect_typed_calls(
    graph: &Graph,
    args: [Option<u32>; 4],
    mut limits: Limits,
) -> TypedCallsReport {
    limits.instructions = limits.instructions.min(65536);
    let init = args.map(|arg| {
        arg.map(|owner| Value::Pointer {
            owner,
            path: vec![],
            offset: 0,
            defined: graph.entry,
        })
    });
    let mut issues = BTreeSet::new();
    let obs = walk(graph, init, &mut limits, &mut issues, false);
    let mut direct_set = BTreeSet::new();
    for (site_rva, (callee_rva, call_args)) in obs.calls {
        for (arg_idx, val) in call_args.into_iter().enumerate() {
            if let Some(Value::Pointer {
                owner,
                path,
                offset: 0,
                ..
            }) = val
            {
                if path.is_empty() {
                    direct_set.insert(DirectArgFlow {
                        site_rva,
                        callee_rva,
                        callee_arg: arg_idx as u32,
                        owner,
                    });
                }
            }
        }
    }
    TypedCallsReport {
        direct_calls: direct_set.into_iter().collect(),
        virtual_calls: obs.virtual_calls.into_iter().collect(),
        issues,
    }
}
