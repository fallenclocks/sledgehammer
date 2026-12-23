//! Pairs functions of two builds through the code and data that use them.
//!
//! The drill needs functions whose new location is known without looking at the functions
//! themselves. A string answers that only for functions that use one. This module has two
//! more sources:
//!
//! * **Vtables.** The same slot of the same class, by its RTTI name, when the class has as
//!   many virtual functions as before.
//! * **Callers.** Where an old and a new caller are the same instructions, the n-th direct
//!   call in one goes to the same function as the n-th in the other. A caller that changed
//!   but makes as many calls still counts for the part before the change, the part after it,
//!   and any stretch that occurs once in both. Every pair found leads to its own calls.
//!
//! Nothing here compares a paired function's own bytes to decide where it went, so the pairs
//! can judge a matcher that does.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sledgehammer_scan::enumerate_classes;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::x64::{decode_insn, MAX_INSN_LEN};

/// Rounds of dropping functions that two users disagree about.
const MAX_ROUNDS: usize = 16;

/// Fewest neighbouring instructions that a changed caller must share for its calls there to
/// count.
const MIN_SHARED: usize = 8;

/// Most slots read from one vtable.
const MAX_SLOTS: u32 = 512;

/// Number of the stack pointer. Offsets from it are kept: they do not name a field.
const RSP: u8 = 4;

/// Functions whose new location follows from their users, old start to new start, without
/// the `seeds` (pairs that are already known, also old start to new start).
///
/// A function is left out when two users disagree about it, when a user disagrees with its
/// seed, or when two old functions would share it on the new build. Nothing is followed from
/// a function that is left out.
#[must_use]
pub fn pairs_through_uses(
    old: &PeImage<'_>,
    new: &PeImage<'_>,
    seeds: &BTreeMap<u32, u32>,
) -> BTreeMap<u32, u32> {
    let mut known: Vec<(u32, u32)> = seeds.iter().map(|(&o, &n)| (o, n)).collect();
    known.extend(shared_slots(old, new));
    let mut calls: BTreeMap<(u32, u32), Vec<(u32, u32)>> = BTreeMap::new();
    let mut dropped: BTreeSet<u32> = BTreeSet::new();
    for _ in 0..MAX_ROUNDS {
        let mut pairs: BTreeMap<u32, u32> = BTreeMap::new();
        let mut owner: BTreeMap<u32, u32> = BTreeMap::new();
        let mut disputed = BTreeSet::new();
        let mut queue = known.clone();
        while let Some((o, n)) = queue.pop() {
            if dropped.contains(&o) {
                continue;
            }
            match pairs.get(&o) {
                Some(&known) if known == n => continue,
                Some(_) => {
                    disputed.insert(o);
                    continue;
                }
                None => {}
            }
            pairs.insert(o, n);
            if let Some(other) = owner.insert(n, o) {
                disputed.extend([o, other]);
            }
            let next = calls
                .entry((o, n))
                .or_insert_with(|| shared_calls(old, new, o, n));
            queue.extend(next.iter().copied());
        }
        if disputed.is_empty() {
            pairs.retain(|o, _| !seeds.contains_key(o));
            return pairs;
        }
        dropped.extend(disputed);
    }
    // Still disputed after so many rounds: nothing here can be trusted as an answer.
    BTreeMap::new()
}

/// `rva` when a function with unwind data starts there.
fn function_at(image: &PeImage<'_>, rva: u32) -> Option<u32> {
    (image.function_start(rva) == Some(Rva(rva))).then_some(rva)
}

/// The functions in the same slots of the primary vtables of the same classes. A class whose
/// vtable has another length says nothing.
fn shared_slots(old: &PeImage<'_>, new: &PeImage<'_>) -> Vec<(u32, u32)> {
    let tables = |image: &PeImage<'_>| -> BTreeMap<String, Vec<Rva>> {
        enumerate_classes(image, MAX_SLOTS)
            .into_iter()
            .filter_map(|class| {
                let slots = class.primary()?.slots.clone();
                Some((class.decorated, slots))
            })
            .collect()
    };
    let new_tables = tables(new);
    let mut out = Vec::new();
    for (name, a) in tables(old) {
        let Some(b) = new_tables.get(&name).filter(|b| b.len() == a.len()) else {
            continue;
        };
        out.extend(
            a.iter()
                .zip(b)
                .filter_map(|(o, n)| Some((function_at(old, o.0)?, function_at(new, n.0)?))),
        );
    }
    out
}

/// The direct calls of the functions at `o` and `n` that lead to the same function: those in
/// the instructions both start with, both end with, and those in stretches of
/// [`MIN_SHARED`] instructions that occur once in what is left of each. None when the two
/// make a different number of calls.
fn shared_calls(old: &PeImage<'_>, new: &PeImage<'_>, o: u32, n: u32) -> Vec<(u32, u32)> {
    let (a, b) = (instructions(old, o), instructions(new, n));
    // With a call more or less, the added one may be to a near-copy, right beside the old one.
    let calls = |code: &[Insn]| code.iter().filter(|x| x.call.is_some()).count();
    if calls(&a) != calls(&b) {
        return Vec::new();
    }
    let same = |(x, y): &(&Insn, &Insn)| x.shape == y.shape;
    let head = a.iter().zip(&b).take_while(same).count();
    // The two ends must not overlap, or one call would be paired twice.
    let tail = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take(a.len().min(b.len()) - head)
        .take_while(same)
        .count();
    let mut out = BTreeSet::new();
    let mut pair = |a: &[Insn], b: &[Insn]| {
        if a.len() >= MIN_SHARED {
            out.extend(a.iter().zip(b).filter_map(|(x, y)| {
                Some((function_at(old, x.call?)?, function_at(new, y.call?)?))
            }));
        }
    };
    let (mid_a, mid_b) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    pair(&a[..head], &b[..head]);
    pair(&a[a.len() - tail..], &b[b.len() - tail..]);
    let there = stretches(mid_b);
    for (key, at) in stretches(mid_a) {
        if let (Some(i), Some(Some(j))) = (at, there.get(&key)) {
            pair(&mid_a[i..i + MIN_SHARED], &mid_b[*j..*j + MIN_SHARED]);
        }
    }
    out.into_iter().collect()
}

/// Every run of [`MIN_SHARED`] instructions and where it is, `None` when it occurs again.
fn stretches(code: &[Insn]) -> HashMap<Vec<Shape>, Option<usize>> {
    let mut out = HashMap::new();
    for (i, run) in code.windows(MIN_SHARED).enumerate() {
        out.entry(run.iter().map(|x| x.shape).collect())
            .and_modify(|at| *at = None)
            .or_insert(Some(i));
    }
    out
}

/// The bytes of an instruction without what an update moves: distances to code and data, and
/// field offsets. The length is at the end.
type Shape = [u8; MAX_INSN_LEN + 1];

/// An instruction of a caller.
struct Insn {
    shape: Shape,
    /// Target, for a `call rel32`.
    call: Option<u32>,
}

/// The instructions of the function that starts at `rva`, without parts that were split off.
fn instructions(image: &PeImage<'_>, rva: u32) -> Vec<Insn> {
    let code = image
        .runtime_function_for(rva)
        .filter(|f| f.begin == rva)
        .and_then(|f| image.read(Rva(rva), (f.end - f.begin) as usize))
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut i = 0;
    while i < code.len() {
        let decoded = decode_insn(&code[i..]);
        let len = decoded.map_or(1, |d| usize::from(d.len));
        let bytes = &code[i..i + len];
        let mut shape = [0; MAX_INSN_LEN + 1];
        shape[..len].copy_from_slice(bytes);
        shape[MAX_INSN_LEN] = len as u8;
        if let Some(m) = decoded.and_then(|d| d.memory) {
            if m.rip_relative || m.base_reg.is_some_and(|r| r != RSP) {
                let at = usize::from(m.disp_offset);
                shape[at..at + usize::from(m.disp_size)].fill(0);
            }
        }
        let mut call = None;
        match *bytes {
            [op @ (0xE8 | 0xE9), a, b, c, d] => {
                shape[1..5].fill(0);
                if op == 0xE8 {
                    let next = i64::from(rva) + i as i64 + 5;
                    let target = next + i64::from(i32::from_le_bytes([a, b, c, d]));
                    call = u32::try_from(target).ok();
                }
            }
            [0x0F, 0x80..=0x8F, _, _, _, _] => shape[2..6].fill(0),
            [0x70..=0x7F | 0xEB, _] => shape[1] = 0,
            _ => {}
        }
        out.push(Insn { shape, call });
        i += len;
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
    };

    /// One instruction of a synthetic function.
    #[derive(Clone)]
    pub(crate) enum Op {
        /// `mov eax, imm32`: tells one body from another.
        Imm(u32),
        /// `mov rax, [rcx + disp32]`.
        Field(u32),
        /// `call` of the function with this name.
        Call(&'static str),
        /// `lea rcx, [string]`.
        Text(&'static str),
    }

    /// `n` instructions that no other `seed` has.
    pub(crate) fn body(seed: u32, n: u32) -> Vec<Op> {
        (0..n).map(|i| Op::Imm(0x0100_0000 * seed + i)).collect()
    }

    /// A function's name and its instructions.
    pub(crate) type Function = (&'static str, Vec<Op>);

    /// An EXE with `functions` in this order, the first one `shift` bytes into the code, and
    /// a vtable for each of `classes`. Also returns where each function starts.
    pub(crate) fn game(
        functions: &[Function],
        classes: &[(&str, &[&str])],
        shift: usize,
    ) -> (Vec<u8>, BTreeMap<&'static str, u32>) {
        const SPACING: usize = 0x200;
        let mut text = Blob::code(section_rva(0), shift + SPACING * (functions.len() + 1));
        let mut rdata = Blob::data(section_rva(1), 0x3000);
        let starts: BTreeMap<&'static str, u32> = functions
            .iter()
            .enumerate()
            .map(|(i, (name, _))| (*name, text.rva + (shift + SPACING * i) as u32))
            .collect();
        let mut pdata = Blob::data(section_rva(3), functions.len() * 12);
        let mut text_at = 0x10;
        for (i, (name, ops)) in functions.iter().enumerate() {
            let begin = shift + SPACING * i;
            let mut at = begin;
            for op in ops {
                match op {
                    Op::Imm(v) => {
                        text.put(at, &[0xB8]);
                        text.put_u32(at + 1, *v);
                        at += 5;
                    }
                    Op::Field(v) => {
                        text.put(at, &[0x48, 0x8B, 0x81]);
                        text.put_u32(at + 3, *v);
                        at += 7;
                    }
                    Op::Call(callee) => {
                        text.put_call(at, starts[callee]);
                        at += 5;
                    }
                    Op::Text(s) => {
                        let s = rdata.put_cstr(text_at, s);
                        text_at += 0x40;
                        text.put_lea_rcx(at, s);
                        at += 7;
                    }
                }
            }
            text.put(at, &[0xC3]);
            assert!(at + 1 - begin < SPACING, "{name} is too long");
            pdata.put_u32(i * 12, starts[name]);
            pdata.put_u32(i * 12 + 4, starts[name] + (at + 1 - begin) as u32);
            pdata.put_u32(i * 12 + 8, rdata.rva + 0x2F00);
        }
        rdata.put(0x2F00, &[0x01, 0x04, 0x00, 0x00]);
        for (i, (class, slots)) in classes.iter().enumerate() {
            let slots: Vec<u32> = slots.iter().map(|s| starts[s]).collect();
            rdata.put_rtti_vtable(0x2000 + 0x200 * i, DEFAULT_IMAGE_BASE, class, &slots);
        }
        let size = pdata.bytes.len() as u32;
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".data", SCN_DATA, vec![0; 0x100])
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata.rva, size)
            .build_file();
        (file, starts)
    }

    /// `parts` one after another.
    pub(crate) fn code(parts: &[Vec<Op>]) -> Vec<Op> {
        parts.concat()
    }

    fn call(name: &'static str) -> Vec<Op> {
        vec![Op::Call(name)]
    }

    /// The names of the functions found. Checks that each one is right.
    fn found(
        old: &[Function],
        new: &[Function],
        old_classes: &[(&str, &[&str])],
        new_classes: &[(&str, &[&str])],
        seeds: &[&str],
    ) -> Vec<&'static str> {
        let (old, at) = game(old, old_classes, 0);
        let (new, to) = game(new, new_classes, 0x100);
        let old = PeImage::from_file_bytes(&old).unwrap();
        let new = PeImage::from_file_bytes(&new).unwrap();
        let seeds = seeds.iter().map(|s| (at[s], to[s])).collect();
        pairs_through_uses(&old, &new, &seeds)
            .into_iter()
            .map(|(o, n)| {
                let (name, _) = at.iter().find(|(_, &rva)| rva == o).unwrap();
                assert_eq!(to.get(name), Some(&n), "{name}");
                *name
            })
            .collect()
    }

    #[test]
    fn calls_of_a_known_caller_lead_on_even_to_functions_that_changed() {
        let old = [
            ("seed", code(&[body(1, 9), call("a"), body(2, 2)])),
            ("a", code(&[body(3, 9), vec![Op::Field(0x40)], call("b")])),
            ("b", body(4, 12)),
            ("alone", body(5, 12)),
        ];
        // Another order, a moved field, and `b` rewritten.
        let new = [
            ("b", body(6, 20)),
            ("alone", body(5, 12)),
            ("a", code(&[body(3, 9), vec![Op::Field(0x48)], call("b")])),
            ("seed", code(&[body(1, 9), call("a"), body(2, 2)])),
        ];
        assert_eq!(found(&old, &new, &[], &[], &["seed"]), ["a", "b"]);
        assert!(found(&old, &new, &[], &[], &[]).is_empty());
    }

    #[test]
    fn a_changed_caller_counts_only_where_it_is_the_same() {
        let caller =
            |middle: Vec<Op>| code(&[body(1, 9), call("head"), middle, call("tail"), body(2, 9)]);
        let rest = [
            ("head", body(3, 12)),
            ("middle", body(4, 12)),
            ("tail", body(5, 12)),
        ];
        let build = |middle| {
            let mut all = vec![("seed", caller(middle))];
            all.extend(rest.clone());
            all
        };
        let old = build(code(&[body(6, 1), call("middle"), body(7, 1)]));
        let new = build(code(&[body(8, 1), call("middle"), body(9, 1)]));
        assert_eq!(found(&old, &new, &[], &[], &["seed"]), ["head", "tail"]);
        // One call more: it may be to a copy, right beside the call that was there.
        let new = build(code(&[
            body(8, 1),
            call("middle"),
            call("tail"),
            body(9, 1),
        ]));
        assert!(found(&old, &new, &[], &[], &["seed"]).is_empty());
    }

    #[test]
    fn a_function_that_two_users_disagree_about_is_left_out_with_all_it_leads_to() {
        let one = |callee| code(&[body(1, 9), call(callee)]);
        let two = |callee| code(&[body(2, 9), call(callee)]);
        let build = |second| {
            vec![
                ("one", one("a")),
                ("two", two(second)),
                ("a", code(&[body(3, 9), call("c")])),
                ("b", code(&[body(3, 9), call("c")])),
                ("c", body(4, 12)),
            ]
        };
        let seeds = ["one", "two"];
        let (old, same, split) = (build("a"), build("a"), build("b"));
        assert_eq!(found(&old, &same, &[], &[], &seeds), ["a", "c"]);
        assert!(found(&old, &split, &[], &[], &seeds).is_empty());
        // Two old functions that would be one new function are left out as well.
        assert!(found(&split, &old, &[], &[], &seeds).is_empty());
    }

    #[test]
    fn vtable_slots_count_when_the_class_has_as_many_as_before() {
        let old = [("a", body(1, 12)), ("b", body(2, 12)), ("c", body(3, 12))];
        let new = [("c", body(3, 12)), ("b", body(4, 12)), ("a", body(1, 12))];
        let actor = ".?AVActor@game@@";
        let two: &[(&str, &[&str])] = &[(actor, &["a", "b"])];
        assert_eq!(found(&old, &new, two, two, &[]), ["a", "b"]);
        let three: &[(&str, &[&str])] = &[(actor, &["a", "b", "c"])];
        assert!(found(&old, &new, two, three, &[]).is_empty());
        let other: &[(&str, &[&str])] = &[(".?AVItem@game@@", &["a", "b"])];
        assert!(found(&old, &new, two, other, &[]).is_empty());
    }
}
