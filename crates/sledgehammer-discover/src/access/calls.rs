//! Static transfers plus caller-supplied, module-scoped symbol metadata.
//! A reference records possible destinations, never observed execution.
use crate::cfg::{Exit, Graph};
use iced_x86::FlowControl;
use serde::Serialize;
use sledgehammer_scan::is_valid_sha256;
use std::collections::{BTreeMap, BTreeSet};

const LIMIT: usize = 8;
type Location<'a> = (&'a str, u32);
type Symbol<'a> = (&'a str, &'a str);

/// How a reference was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Direct call.
    Direct,
    /// Direct jump out of the graph's range, a possible tail call.
    Tail,
    /// Indirect reference through a known import slot.
    Imported,
    /// Other indirect transfer.
    Indirect,
}

/// A destination in a specific module version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Target<'a> {
    /// Owning module digest.
    pub module: &'a str,
    /// Module-relative destination.
    pub rva: u32,
    /// Exact local or export name if established.
    pub name: Option<&'a str>,
}

/// A reachable call or possible tail site. Alternatives are never ranked.
#[derive(Debug, Serialize)]
pub struct Site<'a> {
    /// Source module digest.
    pub module: &'a str,
    /// Enclosing function.
    pub caller: u32,
    /// Transfer instruction.
    pub site: u32,
    /// Call or possible tail classification.
    pub kind: Kind,
    /// Whether control transfers without pushing a return address.
    pub jump: bool,
    /// RIP-relative memory slot, when present.
    pub slot: Option<u32>,
    /// At most eight distinct candidates, sorted for deterministic reports.
    pub targets: BTreeSet<Target<'a>>,
    /// Missing endpoints or truncated alternatives.
    pub incomplete: bool,
}

#[derive(Default)]
struct Choices<T> {
    values: BTreeSet<T>,
    truncated: bool,
}

impl<T: Ord> Choices<T> {
    fn add(&mut self, value: T) {
        self.values.insert(value);
        if self.values.len() > LIMIT {
            self.values.pop_last();
            self.truncated = true;
        }
    }
}

/// Explicitly supplied metadata. Digests must come from verified module records.
/// No filename, runtime address or fallback by spelling identifies a module.
#[derive(Default)]
pub struct Metadata<'a> {
    imports: BTreeMap<Location<'a>, Choices<Symbol<'a>>>,
    exports: BTreeMap<Symbol<'a>, Choices<u32>>,
    indirect: BTreeMap<Location<'a>, Choices<Location<'a>>>,
    locals: BTreeMap<Location<'a>, Choices<&'a str>>,
}

fn validate(module: &str, name: &str) -> Result<(), String> {
    if !is_valid_sha256(module) || name.trim().is_empty() || name.contains('\0') {
        return Err("invalid module digest or empty symbol".into());
    }
    Ok(())
}

impl<'a> Metadata<'a> {
    /// Associate an importer slot with an exact provider and export spelling.
    /// # Errors
    /// Rejects malformed digests or symbol names.
    pub fn import(
        &mut self,
        module: &'a str,
        slot: u32,
        provider: &'a str,
        name: &'a str,
    ) -> Result<(), String> {
        validate(module, name)?;
        validate(provider, name)?;
        self.imports
            .entry((module, slot))
            .or_default()
            .add((provider, name));
        Ok(())
    }

    /// Attach an exported name to its owning module and RVA.
    /// # Errors
    /// Rejects malformed digests or symbol names.
    pub fn export(&mut self, module: &'a str, name: &'a str, rva: u32) -> Result<(), String> {
        validate(module, name)?;
        self.exports.entry((module, name)).or_default().add(rva);
        Ok(())
    }

    /// Associate a possible destination with an exact indirect instruction.
    /// # Errors
    /// Rejects malformed source and destination digests.
    pub fn indirect(
        &mut self,
        module: &'a str,
        site: u32,
        target: &'a str,
        rva: u32,
    ) -> Result<(), String> {
        if !is_valid_sha256(module) || !is_valid_sha256(target) {
            return Err("invalid module digest".into());
        }
        self.indirect
            .entry((module, site))
            .or_default()
            .add((target, rva));
        Ok(())
    }

    /// Add a local name only for the build attested by its symbol record.
    /// # Errors
    /// Rejects missing names, malformed digests and mismatched builds.
    pub fn local(
        &mut self,
        module: &'a str,
        rva: u32,
        symbol_build: &str,
        name: &'a str,
    ) -> Result<(), String> {
        validate(module, name)?;
        if module != symbol_build {
            return Err("symbol build mismatch".into());
        }
        self.locals.entry((module, rva)).or_default().add(name);
        Ok(())
    }
}

impl<'a> Site<'a> {
    fn add(&mut self, module: &'a str, rva: u32, name: Option<&'a str>) {
        self.targets.insert(Target { module, rva, name });
        if self.targets.len() > LIMIT {
            self.targets.pop_last();
            self.incomplete = true;
        }
    }
    fn named(&mut self, meta: &Metadata<'a>, module: &'a str, rva: u32) {
        if let Some(names) = meta.locals.get(&(module, rva)) {
            self.incomplete |= names.truncated;
            for &name in &names.values {
                self.add(module, rva, Some(name));
            }
        } else {
            self.add(module, rva, None);
        }
    }
}

/// Join only reachable call and jump sites to exact scoped facts.
/// # Errors
/// Rejects an invalid source module digest.
pub fn collect<'a>(
    graph: &Graph,
    module: &'a str,
    meta: &Metadata<'a>,
) -> Result<Vec<Site<'a>>, String> {
    if !is_valid_sha256(module) {
        return Err("invalid source module digest".into());
    }
    let mut out = Vec::new();
    for block in graph.blocks.values() {
        let Some(i) = block.instructions.last() else {
            continue;
        };
        let (kind, jump, direct) = match block.exit {
            Exit::Call(Some(r)) => (Kind::Direct, false, Some(r)),
            Exit::Tail(r) => (Kind::Tail, true, Some(r)),
            Exit::Call(None) if i.flow_control() == FlowControl::IndirectCall => {
                (Kind::Indirect, false, None)
            }
            Exit::Call(None) if i.flow_control() == FlowControl::Call => {
                (Kind::Direct, false, None)
            }
            Exit::Unresolved if i.flow_control() == FlowControl::IndirectBranch => {
                (Kind::Indirect, true, None)
            }
            _ => continue,
        };
        let site = i.ip() as u32;
        let slot = if i.is_ip_rel_memory_operand()
            && !matches!(
                i.segment_prefix(),
                iced_x86::Register::FS | iced_x86::Register::GS
            ) {
            u32::try_from(i.ip_rel_memory_address()).ok()
        } else {
            None
        };
        let mut record = Site {
            module,
            caller: graph.entry,
            site,
            kind,
            jump,
            slot,
            targets: BTreeSet::new(),
            incomplete: false,
        };
        if let Some(rva) = direct {
            record.named(meta, module, rva);
        } else if let Some(imports) = slot.and_then(|s| meta.imports.get(&(module, s))) {
            record.kind = Kind::Imported;
            record.incomplete = imports.truncated;
            for &(provider, name) in &imports.values {
                if let Some(exports) = meta.exports.get(&(provider, name)) {
                    record.incomplete |= exports.truncated;
                    for &rva in &exports.values {
                        record.add(provider, rva, Some(name));
                    }
                } else {
                    record.incomplete = true;
                }
            }
        }
        if kind == Kind::Indirect {
            if let Some(candidates) = meta.indirect.get(&(module, site)) {
                record.incomplete |= candidates.truncated;
                for &(owner, rva) in &candidates.values {
                    record.named(meta, owner, rva);
                }
            }
        }
        record.incomplete |= record.targets.is_empty();
        out.push(record);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::build;

    #[test]
    fn equal_rvas_across_modules_do_not_share_symbols_or_slots() {
        let caller = "aa".repeat(32);
        let provider = "bb".repeat(32);
        let other = "cc".repeat(32);
        // call 0x1020; call [rip+0x15]; jmp 0x1020
        let graph = build(
            0x1000,
            &[
                0xe8, 27, 0, 0, 0, 0xff, 0x15, 21, 0, 0, 0, 0xe9, 16, 0, 0, 0,
            ],
        )
        .unwrap();
        let mut data = Metadata::default();
        data.local(&caller, 0x1020, &caller, "local").unwrap();
        assert!(data.local(&caller, 0x1020, &other, "wrong").is_err());
        data.import(&caller, 0x1020, &provider, "entry").unwrap();
        data.export(&other, "entry", 0x1020).unwrap();
        let missing = collect(&graph, &caller, &data).unwrap();
        assert_eq!(missing[1].kind, Kind::Imported);
        assert!(missing[1].targets.is_empty() && missing[1].incomplete);
        data.export(&provider, "entry", 0x1020).unwrap();
        let sites = collect(&graph, &caller, &data).unwrap();
        assert_eq!(sites.len(), 3);
        assert_eq!(sites[0].kind, Kind::Direct);
        assert_eq!(sites[0].targets.first().unwrap().name, Some("local"));
        assert_eq!(sites[1].caller, 0x1000);
        assert_eq!(sites[1].site, 0x1005);
        assert_eq!(sites[1].slot, Some(0x1020));
        assert_eq!(sites[1].targets.len(), 1);
        assert_eq!(sites[1].targets.first().unwrap().module, provider);
        assert!(!sites[1].incomplete);
        assert_eq!(sites[2].kind, Kind::Tail);
        data.indirect(&caller, 0x1005, &other, 0x1400).unwrap();
        let competing = collect(&graph, &caller, &data).unwrap();
        assert_eq!(competing[1].targets.len(), 2);
        let foreign = collect(&graph, &other, &data).unwrap();
        assert_eq!(foreign[1].kind, Kind::Indirect);
        assert_eq!(foreign[0].targets.first().unwrap().name, None);
        assert!(collect(&graph, "fixture.pdb", &data).is_err());
    }

    #[test]
    fn indirect_alternatives_are_scoped_deduplicated_and_bounded() {
        let module = "ab".repeat(32);
        let graph = build(0x1000, &[0xff, 0xd0, 0xff, 0xe0]).unwrap();
        let mut data = Metadata::default();
        for rva in (0..12).rev() {
            data.indirect(&module, 0x1000, &module, rva).unwrap();
        }
        data.indirect(&module, 0x1000, &module, 0).unwrap();
        let sites = collect(&graph, &module, &data).unwrap();
        assert_eq!(sites[0].targets.len(), LIMIT);
        assert_eq!(sites[0].targets.first().unwrap().rva, 0);
        assert!(sites[0].incomplete);
        assert!(!sites[0].jump);
        assert!(sites[1].jump && sites[1].targets.is_empty());
        assert!(sites[1].incomplete);
    }

    #[test]
    fn unrepresentable_direct_target_remains_a_call_without_a_false_join() {
        let module = "ab".repeat(32);
        let graph = build(0, &[0xe8, 0xf0, 0xff, 0xff, 0xff, 0xc3]).unwrap();
        let mut data = Metadata::default();
        data.indirect(&module, 0, &module, 123).unwrap();
        let sites = collect(&graph, &module, &data).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, Kind::Direct);
        assert!(sites[0].incomplete && sites[0].targets.is_empty());
    }
}
