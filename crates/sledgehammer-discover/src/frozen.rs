//! The report of a frozen hunt (`sledgehammer.frozen-hunt/1`): which functions changed the
//! numbers on the screen in a frozen copy of the game, and how.
//!
//! It holds addresses, class names and our own words, and no memory of the game. Every
//! entry is a lead. It approves nothing and names nothing on its own: call the function
//! once in the running game before relying on it.

use serde::{Deserialize, Serialize};
use sledgehammer_emu::frozen::hunt::{Change, Hunt, Lead, Passed};
use sledgehammer_emu::frozen::survey::{Number, Survey};
use sledgehammer_emu::frozen::World;
use sledgehammer_scan::enumerate_classes;

/// Schema of [`FrozenHunt`].
pub const FROZEN_HUNT_SCHEMA: &str = "sledgehammer.frozen-hunt/1";

/// Everything one hunt found. RVAs of one build: keep it private.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenHunt {
    /// Always [`FROZEN_HUNT_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// `clone` when the game played on, `pause` when it stood still for the copy.
    pub copied_by: String,
    /// The numbers read off the screen.
    pub numbers: Vec<NumberSeen>,
    /// Functions of the program.
    pub functions: usize,
    /// Functions tried in both passes. Fewer than `functions` when the time ran out.
    pub tried: usize,
    /// Functions that returned for at least one object.
    pub returned: usize,
    /// Calls made in the copy.
    pub calls: u64,
    /// Finds of one pass that the other one spoke against, left out here.
    pub contradicted: usize,
    /// Functions that change a number and need no object for it, or work on one that the
    /// game's own code hands them, or on another of its class.
    pub leads: Vec<FrozenLead>,
    /// Functions that add to a number or subtract from it on an object that nothing in the
    /// game's code says they are for. Look at the function before calling it.
    pub unsure_leads: Vec<FrozenLead>,
    /// The same for functions that set a number. Most of them set a field of something else.
    pub weak_leads: Vec<FrozenLead>,
}

/// One number read off the screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumberSeen {
    /// What the player calls it.
    pub name: String,
    /// What the screen showed.
    pub value: u32,
    /// Places in memory that held it.
    pub places: usize,
    /// How many of them were watched.
    pub watched: usize,
}

/// One function that changed a number in the copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenLead {
    /// RVA of the function.
    pub rva: u32,
    /// The number it changed.
    pub number: String,
    /// `adds`, `subtracts` or `sets`.
    pub change: String,
    /// The argument it used, counted from 1.
    pub argument: usize,
    /// `whole` in a general register, `decimal` in a vector register.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<String>,
    /// The first argument it worked with; none when a plain number did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<ObjectSeen>,
    /// Other cells of the game's memory the same call changed. A function that changes
    /// little else does just this one thing.
    pub other_changes: usize,
}

/// How to find an object again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectSeen {
    /// Its class, from the program's type information.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// RVA of a global that points to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<u32>,
    /// Its own RVA, when it is part of the program's data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    /// Where in it the number is, when the number is inside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

/// Bytes into an object at which its number may still be part of it.
const MAX_OBJECT: u64 = 0x1_0000;

/// Turns what [`hunt`](sledgehammer_emu::frozen::hunt::hunt) found into a report.
#[must_use]
pub fn report(
    world: &World<'_>,
    build: &str,
    copied_by: &str,
    numbers: &[Number],
    survey: &Survey,
    hunt: &Hunt,
) -> FrozenHunt {
    let objects = Objects::new(world, &hunt.leads);
    let rva = |at: u64| at.wrapping_sub(world.base) as u32;
    let entry = |lead: &Lead| FrozenLead {
        rva: rva(lead.function),
        number: numbers[lead.cell.number].name.clone(),
        change: match lead.change {
            Change::Adds => "adds",
            Change::Subtracts => "subtracts",
            Change::Sets => "sets",
        }
        .into(),
        argument: lead.argument,
        passed: lead.passed.map(|p| {
            match p {
                Passed::Whole => "whole",
                Passed::Decimal => "decimal",
            }
            .into()
        }),
        object: (lead.object != 0).then(|| objects.describe(world, lead)),
        other_changes: lead.other_changes,
    };
    let part = |wanted: &dyn Fn(&Lead) -> bool| -> Vec<FrozenLead> {
        let mut out: Vec<FrozenLead> = Vec::new();
        for lead in hunt.leads.iter().filter(|l| wanted(l)) {
            // One function often changes several cells that hold the same number.
            let entry = entry(lead);
            let same = |o: &FrozenLead| {
                (o.rva, &o.number, &o.change, o.argument)
                    == (entry.rva, &entry.number, &entry.change, entry.argument)
            };
            if !out.iter().any(same) {
                out.push(entry);
            }
        }
        out
    };
    FrozenHunt {
        schema: FROZEN_HUNT_SCHEMA.into(),
        build: build.into(),
        copied_by: copied_by.into(),
        numbers: numbers
            .iter()
            .enumerate()
            .map(|(i, n)| NumberSeen {
                name: n.name.clone(),
                value: n.value,
                places: survey.places[i],
                watched: survey.cells.iter().filter(|c| c.number == i).count(),
            })
            .collect(),
        functions: world.functions.len(),
        tried: hunt.tried,
        returned: hunt.returned,
        calls: hunt.calls,
        contradicted: hunt.contradicted,
        leads: part(&|l| l.fitting),
        unsure_leads: part(&|l| !l.fitting && l.change != Change::Sets),
        weak_leads: part(&|l| !l.fitting && l.change == Change::Sets),
    }
}

/// The names and globals of the objects that leads worked with.
struct Objects {
    classes: Vec<(u64, String)>,
    globals: Vec<(u64, u64)>,
}

impl Objects {
    fn new(world: &World<'_>, leads: &[Lead]) -> Self {
        let mut classes: Vec<(u64, String)> = enumerate_classes(&world.image(), 1)
            .into_iter()
            .flat_map(|class| {
                let name = class.name;
                class
                    .vtables
                    .into_iter()
                    .map(move |v| (world.base + u64::from(v.rva.0), name.clone()))
            })
            .collect();
        classes.sort_unstable();
        let mut wanted: Vec<u64> = leads.iter().map(|l| l.object).collect();
        wanted.sort_unstable();
        wanted.dedup();
        let globals = world
            .globals()
            .iter()
            .flat_map(|&(start, end)| (start.next_multiple_of(8)..end.saturating_sub(7)).step_by(8))
            .filter_map(|at| Some((world.u64(at)?, at)))
            .filter(|(to, _)| wanted.binary_search(to).is_ok())
            .collect();
        Self { classes, globals }
    }

    fn describe(&self, world: &World<'_>, lead: &Lead) -> ObjectSeen {
        let table = world.u64(lead.object);
        let class = table
            .and_then(|t| self.classes.binary_search_by_key(&t, |c| c.0).ok())
            .map(|i| self.classes[i].1.clone());
        let global = self.globals.iter().find(|g| g.0 == lead.object);
        let rva = |at: u64| (at - world.base) as u32;
        let offset = lead.cell.at.wrapping_sub(lead.object);
        ObjectSeen {
            class,
            global: global.map(|g| rva(g.1)),
            rva: world.is_program(lead.object).then(|| rva(lead.object)),
            offset: (offset < MAX_OBJECT).then_some(offset as u32),
        }
    }
}

/// The report in words, for the person at the PC.
#[must_use]
pub fn summary(report: &FrozenHunt) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for n in &report.numbers {
        let _ = writeln!(
            out,
            "{} {}: in {} places, {} watched",
            n.name, n.value, n.places, n.watched
        );
    }
    let _ = writeln!(
        out,
        "{} of {} functions tried, {} returned, {} calls",
        report.tried, report.functions, report.returned, report.calls
    );
    for (title, leads) in [
        ("Leads", &report.leads),
        (
            "Unsure, since nothing in the game's code hands that object to that function",
            &report.unsure_leads,
        ),
    ] {
        let _ = writeln!(out, "\n{title}: {}", leads.len());
        for lead in leads {
            let _ = write!(
                out,
                "  0x{:X} {} argument {}",
                lead.rva, lead.change, lead.argument
            );
            if let Some(passed) = &lead.passed {
                let _ = write!(out, " ({passed})");
            }
            let _ = write!(
                out,
                "{} {}",
                match lead.change.as_str() {
                    "adds" => " to",
                    "subtracts" => " from",
                    _ => " as",
                },
                lead.number
            );
            if let Some(object) = &lead.object {
                let what = object.class.as_deref().unwrap_or("an object");
                let _ = write!(out, ", on {what}");
                if let Some(at) = object.rva {
                    let _ = write!(out, " at 0x{at:X}");
                }
                if let Some(at) = object.global {
                    let _ = write!(out, " that 0x{at:X} points to");
                }
                if let Some(at) = object.offset {
                    let _ = write!(out, " (number at +0x{at:X})");
                }
            }
            let _ = writeln!(out, ", {} other changes", lead.other_changes);
        }
    }
    let _ = writeln!(
        out,
        "\n{} functions that only set a field of an object nothing says they are for are in \
         the report as weak leads.\n\
         These are leads from a frozen copy. Call one in the running game before you rely on it.",
        report.weak_leads.len()
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_emu::frozen::hunt::{hunt, Limits};
    use sledgehammer_emu::frozen::survey::survey;
    use sledgehammer_emu::frozen::{Region, Source};
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE as BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
    };

    const HEAP: u64 = 0x2_0000_0000;

    /// A program image and one page of heap.
    struct Game {
        regions: [Region; 2],
        image: Vec<u8>,
        heap: Vec<u8>,
    }

    impl Source for Game {
        fn regions(&self) -> &[Region] {
            &self.regions
        }
        fn read(&self, address: u64, into: &mut [u8]) -> bool {
            let (start, bytes) = if address < HEAP {
                (BASE, &self.image)
            } else {
                (HEAP, &self.heap)
            };
            let at = (address - start) as usize;
            bytes
                .get(at..at + into.len())
                .map(|from| into.copy_from_slice(from))
                .is_some()
        }
        fn modules(&self) -> &[u64] {
            &[BASE]
        }
        fn thread(&self) -> u64 {
            HEAP
        }
    }

    /// A player with 87 health at +8, a function that adds to it, one that sets it, and one
    /// made for a chest that adds to whatever is at +8 there.
    fn game() -> Game {
        let mut code = Blob::code(section_rva(0), 0x1000);
        let heal = code.put(0x10, &[0x01, 0x51, 0x08, 0xC3]);
        let set = code.put(0x20, &[0x89, 0x51, 0x08, 0xC3]);
        let fill = code.put(0x30, &[0x01, 0x51, 0x08, 0x90, 0xC3]);
        let label = code.put(0x40, &[0x89, 0x51, 0x08, 0x90, 0xC3]);
        let mut tables = Blob::data(section_rva(1), 0x1000);
        let player = tables.put_rtti_vtable(0, BASE, ".?AVPlayer@@", &[heal, set]);
        let chest = tables.put_rtti_vtable(0x200, BASE, ".?AVChest@@", &[fill, label]);
        let mut data = Blob::data(section_rva(2), 0x1000);
        data.put_u64(0x40, HEAP + 0x100);
        let mut heap = Blob::data(0, 0x1000);
        heap.put_u64(0x100, BASE + u64::from(player));
        heap.put_u32(0x108, 87);
        heap.put_u64(0x800, BASE + u64::from(chest));
        let image = PeBuilder::new()
            .section(".text", SCN_CODE, code.bytes)
            .section(".rdata", SCN_RDATA, tables.bytes)
            .section(".data", SCN_DATA, data.bytes)
            .build_mapped();
        let region = |start, len: usize, private| Region {
            start,
            len: len as u64,
            writable: true,
            executable: false,
            private,
        };
        Game {
            regions: [region(BASE, image.len(), false), region(HEAP, 0x1000, true)],
            image,
            heap: heap.bytes,
        }
    }

    #[test]
    fn a_report_says_what_was_found_and_where_the_object_is() {
        let game = game();
        let world = World::new(&game).unwrap();
        let numbers = [Number {
            name: "health".into(),
            value: 87,
        }];
        let found = survey(&world, &numbers);
        let result = hunt(&world, &found, &Limits::default(), &|_| ());
        let report = report(&world, "abc", "clone", &numbers, &found, &result);

        let on_the_player = FrozenLead {
            rva: section_rva(0) + 0x10,
            number: "health".into(),
            change: "adds".into(),
            argument: 2,
            passed: Some("whole".into()),
            object: Some(ObjectSeen {
                class: Some("Player".into()),
                global: Some(section_rva(2) + 0x40),
                rva: None,
                offset: Some(8),
            }),
            other_changes: 0,
        };
        let sets = FrozenLead {
            rva: section_rva(0) + 0x20,
            change: "sets".into(),
            ..on_the_player.clone()
        };
        assert_eq!(report.leads, [on_the_player.clone(), sets.clone()]);
        let fill = FrozenLead {
            rva: section_rva(0) + 0x30,
            ..on_the_player
        };
        assert_eq!(report.unsure_leads, [fill]);
        let label = FrozenLead {
            rva: section_rva(0) + 0x40,
            ..sets
        };
        assert_eq!(report.weak_leads, [label]);
        assert_eq!((report.functions, report.tried), (4, 4));
        assert_eq!(
            (report.numbers[0].places, report.numbers[0].watched),
            (1, 1)
        );

        let text = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<FrozenHunt>(&text).unwrap(), report);
        let words = summary(&report);
        for line in [
            "  0x1010 adds argument 2 (whole) to health, on Player that 0x21040 points to \
             (number at +0x8), 0 other changes",
            "Unsure, since nothing in the game's code hands that object to that function: 1",
            "Call one in the running game before you rely on it.",
        ] {
            assert!(words.contains(line), "{words}");
        }
    }
}
