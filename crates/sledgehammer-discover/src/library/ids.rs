//! IDs out of answers, and what each of them rests on.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map as Json, Value as Any};
use sledgehammer_index::classes::Classes;
use sledgehammer_index::discover::{
    decorate_type_name, propose_data_signatures, propose_signatures,
};
use sledgehammer_scan::{PeImage, Rva};

use super::join::{type_of, Known};
use super::numbers::{is_one, one, Numbers};
use super::traces::Walk;
use super::{is_hash, Answers, Need, Thing, ThingAnswer, Wanted};
use crate::living::names::{field_signatures, ValueType};
use crate::living::trace::Path;
use crate::living::ways::{Length, Way};

/// What an ID rests on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// How much depends on it.
    #[serde(default)]
    pub need: Need,
    /// It is a function. Its signatures were made from the answer, so they prove nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub function: bool,
    /// The game's own list has this name at this place.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub named: bool,
    /// Something was seen at this place in the running game, and it can be a value of that type.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub seen: bool,
    /// Signatures in the program's code that lead there.
    #[serde(default)]
    pub signatures: usize,
    /// The way there was the same after the game was started again. None when it was started
    /// once only, or when the ID is no way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<bool>,
    /// Numbers that the running game had there while its screen showed the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_screen: Vec<String>,
    /// What the function did with the save when it ran in a copy of the game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_copy: Option<String>,
    /// Why somebody thinks that it is what the ID says.
    pub why: String,
}

/// How far an ID can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// The place and its meaning were seen in the running game: two different numbers were the
    /// same as on its screen.
    Proven,
    /// The place was found on two roads that do not know of each other. The meaning is an
    /// answer.
    PlaceProven,
    /// One road only.
    Lead,
}

impl Proof {
    /// How far to trust it.
    #[must_use]
    pub fn trust(&self) -> Trust {
        if self.function {
            return Trust::Lead;
        }
        if self.restart != Some(false) && super::numbers::changed(&self.on_screen) {
            return Trust::Proven;
        }
        let roads = usize::from(self.named)
            + usize::from(self.seen)
            + usize::from(self.signatures > 0)
            + usize::from(self.restart == Some(true));
        if self.restart != Some(false) && roads >= 2 {
            Trust::PlaceProven
        } else {
            Trust::Lead
        }
    }
}

/// The table, and what to know about it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Made {
    /// The table, in the format of FableExt.
    pub table: Any,
    /// What each ID in it rests on.
    pub proofs: BTreeMap<String, Proof>,
    /// How to read each value from the running game: the global, then what to add before each
    /// further read, and the type.
    pub reads: BTreeMap<String, Read>,
    /// How to get to each thing: the global, then what to add before each further read.
    pub roots: BTreeMap<String, (u64, Vec<u32>)>,
    /// What is not in it, with the reason.
    pub left_out: BTreeMap<String, String>,
}

/// How to get to a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Read {
    /// The global, from the start of the program.
    pub global: u64,
    /// Pointers to follow from there.
    pub steps: Vec<u32>,
    /// Where the value is in the last object.
    pub offset: u32,
    /// Its type.
    #[serde(rename = "type")]
    pub value: ValueType,
    /// How much the game has for one that mods see.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub divide: u32,
    /// The value itself stands at the global, and no pointer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub here: bool,
}

/// What the IDs are made from.
pub struct Sources<'a> {
    /// What the framework wants.
    pub wanted: &'a Wanted,
    /// What was decided.
    pub answers: &'a Answers,
    /// What is known of the build.
    pub known: &'a Known,
    /// The program file, and its classes when its code can be read.
    pub image: &'a PeImage<'a>,
    /// The classes, for signatures of fields.
    pub classes: Option<&'a Classes>,
    /// Whether the code can be read. Without it there are no signatures.
    pub readable: bool,
    /// Maps of the same build from other starts of the game.
    pub other_starts: &'a [crate::living::map::Map],
    /// Numbers that were on the screen, by ID.
    pub on_screen: &'a BTreeMap<String, Vec<String>>,
    /// Places that were found by such numbers, by ID.
    pub numbers: &'a BTreeMap<String, Numbers>,
    /// Things that were found by letting them walk and stand.
    pub walks: &'a BTreeMap<String, Walk>,
}

struct Maker<'a> {
    from: Sources<'a>,
    ids: Json<String, Any>,
    offsets: Json<String, Any>,
    gameplay: Json<String, Any>,
    items: Json<String, Any>,
    records: Json<String, Any>,
    made: Made,
}

/// How to get to a thing: the IDs to follow, and the same as places.
struct Root {
    ids: Vec<String>,
    global: u64,
    steps: Vec<u32>,
    kind: Option<usize>,
}

/// Makes the IDs.
#[must_use]
pub fn make(from: Sources<'_>) -> Made {
    let (wanted, answers) = (from.wanted, from.answers);
    let mut maker = Maker {
        from,
        ids: Json::new(),
        offsets: Json::new(),
        gameplay: Json::new(),
        items: Json::new(),
        records: Json::new(),
        made: Made::default(),
    };
    let mut roots: BTreeMap<&String, Root> = BTreeMap::new();
    for (name, thing) in &wanted.things {
        match answers.things.get(name) {
            Some(answer) => {
                if let Some(root) = maker.thing_of(name, thing, answer) {
                    let way = (root.global, root.steps.clone());
                    maker.made.roots.insert(name.clone(), way);
                    roots.insert(name, root);
                }
            }
            None => maker.leave_out(name, answers),
        }
    }
    for (id, value) in &wanted.values {
        let Some(answer) = answers.values.get(id) else {
            maker.leave_out(id, answers);
            continue;
        };
        let place = maker.place(answer);
        let placed =
            place.and_then(|place| maker.value(id, value, answer, place, roots.get(&value.of)));
        if let Err(why) = placed {
            maker.made.left_out.insert(id.clone(), why);
        }
    }
    for id in wanted.functions.keys() {
        match answers.functions.get(id) {
            Some(answer) => {
                if let Err(why) = maker.function(id, answer) {
                    maker.made.left_out.insert(id.clone(), why);
                }
            }
            None => maker.leave_out(id, answers),
        }
    }
    maker.finish()
}

/// Where an answer says that a value is.
struct Place {
    class: String,
    offset: u32,
    value: ValueType,
    named: bool,
    kind: Option<usize>,
    /// Where it is from the start of the program, for one that is in no object.
    global: Option<u64>,
    /// With these, the global holds an address and the value is in the object at their end.
    steps: Option<Vec<u32>>,
    divide: u32,
}

impl Maker<'_> {
    fn leave_out(&mut self, name: &str, answers: &Answers) {
        let why = answers.none.get(name).cloned();
        let why = why.unwrap_or_else(|| match answers.in_program(self.from.wanted, name) {
            true => "its value is in the program's own data".into(),
            false => "nobody has decided yet".into(),
        });
        self.made.left_out.insert(name.into(), why);
    }

    /// The best way to a kind, and whether it was the same after another start.
    fn way(&self, kind: usize) -> Option<(Way, Option<bool>)> {
        let map = self.from.known.map.as_ref()?;
        let ways = &map.kinds.get(kind)?.ways;
        let mut starts = 0;
        let mut kept: Vec<&Way> = ways.iter().collect();
        for other in self
            .from
            .other_starts
            .iter()
            .filter(|o| o.build == map.build)
        {
            starts += 1;
            let there: Vec<&Way> = other.kinds.iter().flat_map(|k| &k.ways).collect();
            kept.retain(|w| there.iter().any(|t| w.is_same(t)));
        }
        let all = if kept.is_empty() {
            ways.iter().collect()
        } else {
            kept.clone()
        };
        // One that a framework can follow, and that code uses, is worth more than a short one.
        let best = all.into_iter().max_by_key(|w| {
            let good = w.list.is_none_or(|l| l.at.is_some());
            let used = !self.global_signatures(w.global).is_empty();
            (good, used, std::cmp::Reverse(w.steps.len()))
        })?;
        Some((best.clone(), (starts > 0).then_some(!kept.is_empty())))
    }

    fn global_signatures(&self, global: u64) -> Vec<Any> {
        let Some(at) = u32::try_from(global).ok().filter(|_| self.from.readable) else {
            return Vec::new();
        };
        let (found, _) = propose_data_signatures(self.from.image, Rva(at));
        found.iter().map(|p| json!(p.signature)).collect()
    }

    fn add(&mut self, id: &str, entry: Any, offset: u64, proof: Proof) {
        self.ids.insert(id.into(), entry);
        self.offsets
            .insert(id.into(), json!(format!("0x{offset:X}")));
        self.made.proofs.insert(id.into(), proof);
    }

    /// Adds what leads to a thing, by its kind or by a way that the answer gives.
    fn thing_of(&mut self, name: &str, thing: &Thing, answer: &ThingAnswer) -> Option<Root> {
        let (Some(global), kind) = (&answer.global, answer.kind) else {
            if let Some(kind) = answer.kind {
                return self.thing(name, thing, kind, &answer.why);
            }
            let why = "the answer needs a kind or a global".into();
            self.made.left_out.insert(name.into(), why);
            return None;
        };
        let global = match self.in_data(global) {
            Ok(global) => global,
            Err(why) => {
                self.made.left_out.insert(name.into(), why);
                return None;
            }
        };
        if !thing.one {
            let why = "a way to one of them is no way to all";
            self.made.left_out.insert(name.into(), why.into());
            return None;
        }
        let walk = self.from.walks.get(name);
        let same = |p: &Path| p.global == global && p.steps == answer.steps;
        let held = walk.is_some_and(|w| w.restarted && w.ways.iter().any(|w| same(&w.path)));
        let why = format!("{} (found by letting it walk and stand)", answer.why);
        let about = format!("Leads to: {}", thing.about);
        let mut root = self.led(
            &thing.root,
            &about,
            (global, &answer.steps),
            thing.need,
            held.then_some(true),
            &why,
        );
        root.kind = kind;
        Some(root)
    }

    /// The place of a global that an answer has.
    fn in_data(&self, global: &str) -> Result<u64, String> {
        let hex = global.trim_start_matches("0x").trim_start_matches("0X");
        let at = u64::from_str_radix(hex, 16).map_err(|_| "its global is no hex number")?;
        let mut sections = self.from.image.sections().iter();
        match sections.any(|s| s.contains(at) && !s.is_executable()) {
            true => Ok(at),
            false => Err(format!("{global} is not in the program's data")),
        }
    }

    /// Adds a global and the pointers behind it, for a way that no map has.
    fn led(
        &mut self,
        id: &str,
        about: &str,
        (global, steps): (u64, &[u32]),
        need: Need,
        restart: Option<bool>,
        why: &str,
    ) -> Root {
        let signatures = self.global_signatures(global);
        let proof = Proof {
            need,
            signatures: signatures.len(),
            restart,
            why: why.into(),
            seen: true,
            ..Proof::default()
        };
        let entry = json!({ "kind": "data", "description": about, "signatures": signatures });
        self.add(id, entry, global, proof);
        let mut root = Root {
            ids: vec![id.into()],
            global,
            steps: steps.to_vec(),
            kind: None,
        };
        for (i, &offset) in steps.iter().enumerate() {
            let step = format!("{id}_way_{}", i + 1);
            self.pointer(&step, None, None, offset, need, restart);
            root.ids.push(step);
        }
        root
    }

    /// Adds the global and the pointers that lead to a thing, and its list.
    fn thing(&mut self, name: &str, thing: &Thing, kind: usize, why: &str) -> Option<Root> {
        let Some((way, restart)) = self.way(kind) else {
            let why = "no way from the program to it was found";
            self.made.left_out.insert(thing.root.clone(), why.into());
            return None;
        };
        let signatures = self.global_signatures(way.global);
        let proof = Proof {
            need: thing.need,
            signatures: signatures.len(),
            restart,
            why: format!("{why} ({})", way.line()),
            seen: true,
            ..Proof::default()
        };
        let entry = json!({
            "kind": "data",
            "description": format!("Leads to: {}", thing.about),
            "signatures": signatures,
        });
        self.add(&thing.root, entry, way.global, proof);
        let mut root = Root {
            ids: vec![thing.root.clone()],
            global: way.global,
            steps: Vec::new(),
            kind: Some(kind),
        };
        let hops = way.steps.len() - usize::from(way.list.is_some_and(|l| l.at.is_some()));
        for (i, step) in way.steps[..hops].iter().enumerate() {
            let id = format!("{}_way_{}", thing.root, i + 1);
            self.pointer(
                &id,
                step.of.as_deref(),
                step.table,
                step.offset,
                thing.need,
                restart,
            );
            root.ids.push(id);
            root.steps.push(step.offset);
        }
        if let (Some(list), Some(_)) = (way.list, &thing.list) {
            let Some(at) = list.at else {
                let why = "its list stands in the program's own data, which a table cannot say yet";
                self.made
                    .left_out
                    .insert(format!("{name} list"), why.into());
                return Some(root);
            };
            if !list.in_place && list.step != 8 {
                let why =
                    "its list keeps something beside each entry, which a table cannot say yet";
                self.made
                    .left_out
                    .insert(format!("{name} list"), why.into());
                return Some(root);
            }
            let last = way.steps.last()?;
            let (of, table) = (last.of.as_deref(), last.table);
            let id = |part: &str| format!("{}_{part}", thing.root);
            self.pointer(&id("first"), of, table, at, thing.need, restart);
            let (key, part, offset) = match list.length {
                Length::End => ("end", id("end"), at + 8),
                Length::Count => ("count", id("count"), at + 8),
                Length::RoomCount => ("count", id("count"), at + 12),
                Length::Slots => ("count", id("count"), at + list.slots?.count),
            };
            if key == "end" {
                self.pointer(&part, of, table, offset, thing.need, restart);
            } else {
                let value = ValueType::U32;
                self.field(&part, of, table, offset, value, thing.need, restart);
            }
            let mut entry = json!({ "kind": "array", "object": root.ids, "items": id("first") });
            entry[key] = json!(part);
            if list.in_place {
                entry["stride"] = json!(list.step);
            }
            if let Some(slots) = list.slots {
                let flags = id("flags");
                let offset = at + slots.flags;
                self.pointer(&flags, of, table, offset, thing.need, restart);
                entry["flags"] = json!(flags);
                entry["free"] = json!(slots.free);
            }
            self.records
                .insert(name.into(), json!({ "list": entry, "fields": {} }));
        }
        Some(root)
    }

    /// Notes that these numbers were read by way of an ID.
    fn shown(&mut self, id: &str, numbers: &[String]) {
        if let Some(proof) = self.made.proofs.get_mut(id) {
            if numbers.len() > proof.on_screen.len() {
                proof.on_screen = numbers.to_vec();
            }
        }
    }

    fn pointer(
        &mut self,
        id: &str,
        of: Option<&str>,
        table: Option<u64>,
        offset: u32,
        need: Need,
        restart: Option<bool>,
    ) {
        self.field(id, of, table, offset, ValueType::Ptr, need, restart);
    }

    /// Adds a field that was found by its place in memory alone.
    #[allow(clippy::too_many_arguments)]
    fn field(
        &mut self,
        id: &str,
        of: Option<&str>,
        table: Option<u64>,
        offset: u32,
        value: ValueType,
        need: Need,
        restart: Option<bool>,
    ) {
        let signatures = self.signatures(table, offset);
        let proof = Proof {
            need,
            seen: true,
            signatures: signatures.len(),
            restart,
            why: "it is a part of a way that was walked in the running game".into(),
            ..Proof::default()
        };
        let entry = entry(
            of.unwrap_or("Unknown"),
            value,
            signatures,
            "A part of a way",
        );
        self.add(id, entry, offset.into(), proof);
    }

    fn signatures(&self, table: Option<u64>, offset: u32) -> Vec<Any> {
        let Some(classes) = self.from.classes else {
            return Vec::new();
        };
        let Some(table) = table.and_then(|t| u32::try_from(t).ok()) else {
            return Vec::new();
        };
        let found = field_signatures(self.from.image, classes, table, offset);
        found.iter().map(|s| json!(s)).collect()
    }

    fn place(&self, answer: &super::ValueAnswer) -> Result<Place, String> {
        let known = self.from.known;
        if let (Some(class), Some(field)) = (&answer.class, &answer.field) {
            known
                .class(class)
                .ok_or(format!("the game names no class '{class}'"))?;
            let all = known.fields(class);
            let found = all
                .iter()
                .find(|(_, f)| &f.name == field || f.other_names.contains(field));
            let (_, f) = found.ok_or(format!("{class} has no field '{field}'"))?;
            if f.apart {
                return Err(format!("{class}.{field} is in a block of its own"));
            }
            let offset = f
                .offset
                .ok_or(format!("the place of {class}.{field} is not known"))?;
            if answer.offset.is_some_and(|o| o != offset) {
                return Err(format!(
                    "{class}.{field} is at {offset:#x}, and the answer says something else"
                ));
            }
            let kind = known.kind_of(class);
            let seen = kind.and_then(|k| known.seen(k, offset));
            let value = answer.value.or_else(|| type_of(f, seen));
            return Ok(Place {
                global: None,
                steps: None,
                divide: answer.divide.unwrap_or(1).max(1),
                class: class.clone(),
                offset,
                value: value.ok_or("its type is not clear: put \"type\" into the answer")?,
                named: f.grade.as_deref() != Some("lead") && !is_hash(&f.name),
                kind,
            });
        }
        if let Some(global) = &answer.global {
            let at = self.in_data(global)?;
            return Ok(Place {
                class: "Unknown".into(),
                offset: answer
                    .offset
                    .filter(|_| answer.steps.is_some())
                    .unwrap_or(0),
                steps: answer.steps.clone(),
                value: answer.value.ok_or("the answer needs a \"type\"")?,
                named: false,
                kind: None,
                global: Some(at),
                divide: answer.divide.unwrap_or(1).max(1),
            });
        }
        let (Some(kind), Some(offset)) = (answer.kind, answer.offset) else {
            return Err(
                "the answer needs a class and a field, a kind and an offset, or a global".into(),
            );
        };
        let map = known.map.as_ref().ok_or("there is no map")?;
        let seen = map
            .kinds
            .get(kind)
            .ok_or(format!("the map has no kind {kind}"))?;
        if offset as usize >= seen.size {
            return Err(format!("{offset:#x} is outside of kind {kind}"));
        }
        Ok(Place {
            class: seen.name.clone().unwrap_or_else(|| "Unknown".into()),
            offset,
            value: answer.value.ok_or("the answer needs a \"type\"")?,
            named: false,
            kind: Some(kind),
            global: None,
            steps: None,
            divide: answer.divide.unwrap_or(1).max(1),
        })
    }

    /// How to read a value that stands in the program's own data.
    fn global_recipe(
        &mut self,
        id: &str,
        value: &super::Value,
        answer: &super::ValueAnswer,
        place: &Place,
        global: u64,
    ) {
        let part = |id: &str, divide: u32| {
            let kind = format!("{:?}", place.value).to_lowercase();
            let mut part = json!({ "data": id, "type": kind });
            if divide > 1 {
                part["divide"] = json!(divide);
            }
            part
        };
        let mut parts = vec![part(id, place.divide)];
        if answer.minutes_behind {
            let minute = format!("{id}_minute");
            let at = global + place.value.size() as u64;
            let entry = json!({
                "kind": "data",
                "description": format!("The minute of `{id}`"),
                "signatures": self.global_signatures(at),
            });
            let mut proof = self.made.proofs[id].clone();
            proof.signatures = entry["signatures"].as_array().map_or(0, Vec::len);
            self.add(&minute, entry, at, proof);
            parts.push(part(&minute, 60));
        }
        if let Some(function) = &value.reads {
            let recipe = json!({ "kind": "global", "parts": parts });
            self.gameplay.insert(function.clone(), recipe);
        }
        if value.item.is_some() {
            let why = "it is in the program's own data, and an item needs an object that has it. \
                       Look for the same number in what the player leads to";
            self.made.left_out.insert(format!("{id} item"), why.into());
        }
    }

    fn value(
        &mut self,
        id: &str,
        value: &super::Value,
        answer: &super::ValueAnswer,
        place: Place,
        root: Option<&Root>,
    ) -> Result<(), String> {
        let known = self.from.known;
        let table = place.kind.and_then(|k| known.map.as_ref()?.kinds[k].table);
        let signatures = match place.global {
            Some(_) if place.steps.is_some() => Vec::new(),
            Some(global) => self.global_signatures(global),
            None => self.signatures(table, place.offset),
        };
        let seen = place.kind.and_then(|k| known.seen(k, place.offset));
        let mut on_screen = self.from.on_screen.get(id).cloned().unwrap_or_default();
        // Ranking a short list cannot distinguish a gameplay field from a
        // synchronised display copy. Only inherit unambiguous observations.
        let spot = self.from.numbers.get(id).filter(|n| {
            n.sure().is_some()
                && n.places.iter().any(|s| {
                    (s.kind, s.global, s.offset) == (place.kind, place.global, place.offset)
                        && (s.value, s.divide) == (place.value, place.divide)
                        && s.steps == place.steps
                        && s.minutes_behind == answer.minutes_behind
                })
        });
        if self.from.numbers.contains_key(id) && spot.is_none() {
            // A later comparison can split two routes previously thought identical.
            // The old reading of a single chosen route cannot settle that conflict.
            on_screen.clear();
        }
        on_screen.extend(spot.into_iter().flat_map(|n| n.shown.clone()));
        let proof = Proof {
            need: value.need,
            function: false,
            in_copy: None,
            named: place.named,
            seen: seen.is_some_and(|f| can_be(f, place.value)),
            signatures: signatures.len(),
            restart: None,
            on_screen: on_screen.clone(),
            why: answer.why.clone(),
        };
        if let (Some(global), Some(steps)) = (place.global, &place.steps) {
            if !self.from.wanted.things[&value.of].one {
                return Err("a way to one of them is no way to all".into());
            }
            let held = self.from.numbers.get(id).is_some_and(|n| n.restarted);
            let restart = (held && spot.is_some()).then_some(true);
            let made = entry(&place.class, place.value, signatures, &value.about);
            let mut proof = proof;
            proof.seen = true;
            proof.restart = restart;
            self.add(id, made, place.offset.into(), proof);
            let about = format!("Leads to: {}", value.about);
            let root = format!("{id}_root");
            let way = (global, steps.as_slice());
            let root = self.led(&root, &about, way, value.need, restart, &answer.why);
            for used in &root.ids {
                self.shown(used, &on_screen);
            }
            self.recipe(id, value, &place, root.ids, root.global, root.steps);
            return Ok(());
        }
        if let Some(global) = place.global {
            let entry = json!({
                "kind": "data",
                "description": value.about,
                "signatures": signatures,
            });
            self.add(id, entry, global, proof);
            let read = Read {
                global,
                steps: Vec::new(),
                offset: 0,
                value: place.value,
                divide: place.divide,
                here: true,
            };
            self.made.reads.insert(id.into(), read);
            self.global_recipe(id, value, answer, &place, global);
            return Ok(());
        }
        let made = entry(&place.class, place.value, signatures, &value.about);
        self.add(id, made, place.offset.into(), proof);

        let Some((root, kind)) = root.and_then(|r| Some((r, place.kind?))) else {
            let mut why = format!(
                "nothing leads there yet: `{}` has no answer with a way to it",
                value.of
            );
            if place.divide > 1 {
                let _ = write!(why, ". The game keeps it {} times as large", place.divide);
            }
            self.made.left_out.insert(format!("{id} way"), why);
            return Ok(());
        };
        let Some(path) = root.kind.and_then(|from| known.path(from, kind)) else {
            let why = "its place is known, and no way to it from the thing was found";
            self.made.left_out.insert(format!("{id} way"), why.into());
            return Ok(());
        };
        let map = known.map.as_ref();
        // What leads to the right number at two times is the right way.
        for used in &root.ids {
            self.shown(used, &on_screen);
        }
        let mut hops = Vec::new();
        for (i, &(from, offset)) in path.iter().enumerate() {
            let step = format!("{id}_way_{}", i + 1);
            let holder = map.map(|m| &m.kinds[from]);
            let of = holder.and_then(|k| k.name.clone());
            let table = holder.and_then(|k| k.table);
            self.pointer(&step, of.as_deref(), table, offset, value.need, None);
            self.shown(&step, &on_screen);
            hops.push(step);
        }
        let thing = &self.from.wanted.things[&value.of];
        if thing.one {
            let object = root.ids.iter().chain(&hops).cloned().collect();
            let steps = root.steps.iter().copied().chain(path.iter().map(|p| p.1));
            self.recipe(id, value, &place, object, root.global, steps.collect());
        } else if let (Some(record), Some(list)) = (&value.record, self.records.get_mut(&value.of))
        {
            if record == "id" {
                if hops.is_empty() {
                    list["id"] = json!(id);
                }
            } else {
                let mut field = json!({ "field": id });
                if !hops.is_empty() {
                    field["path"] = json!(hops);
                }
                if place.divide > 1 {
                    field["divide"] = json!(place.divide);
                }
                if let Some(read_as) = &answer.read_as {
                    field["as"] = json!(read_as);
                }
                list["fields"][record] = field;
            }
        }
        Ok(())
    }

    /// How to read a value in the object that these IDs lead to.
    fn recipe(
        &mut self,
        id: &str,
        value: &super::Value,
        place: &Place,
        object: Vec<String>,
        global: u64,
        steps: Vec<u32>,
    ) {
        let mut recipe = json!({ "kind": "field", "object": object, "field": id });
        if place.divide > 1 {
            recipe["divide"] = json!(place.divide);
        }
        if let Some(function) = &value.reads {
            self.gameplay.insert(function.clone(), recipe.clone());
        }
        if let Some(item) = &value.item {
            self.items.insert(item.clone(), recipe);
        }
        let read = Read {
            global,
            steps,
            offset: place.offset,
            value: place.value,
            divide: place.divide,
            here: false,
        };
        self.made.reads.insert(id.into(), read);
    }

    fn function(&mut self, id: &str, answer: &super::FunctionAnswer) -> Result<(), String> {
        let rva = answer.at().ok_or("its address is no hex number")?;
        let wanted = &self.from.wanted.functions[id];
        if let Some(other) = self.from.known.contradicts(wanted, rva) {
            return Err(format!(
                "the answer is another function than 0x{other:X}, which did this with the \
                 game's own save in a copy of the game"
            ));
        }
        if !self.from.readable {
            return Err(
                "the code cannot be read, so nothing tells whether a function starts there".into(),
            );
        }
        let (found, notes) = propose_signatures(self.from.image, Rva(rva), &[]);
        if found.is_empty() {
            return Err(format!("no signature leads there: {}", notes.join("; ")));
        }
        let signatures: Vec<Any> = found.iter().map(|p| json!(p.signature)).collect();
        let named = self.from.known.functions.iter().any(|f| f.rva == rva);
        let proof = Proof {
            need: wanted.need,
            function: true,
            named,
            signatures: signatures.len(),
            in_copy: self.from.known.did_in_copy(wanted, rva),
            why: answer.why.clone(),
            ..Proof::default()
        };
        let entry = json!({
            "kind": "function",
            "description": wanted.about,
            "signatures": signatures,
        });
        self.add(id, entry, rva.into(), proof);
        Ok(())
    }

    fn finish(mut self) -> Made {
        let mut lists = Json::new();
        for (name, list) in std::mem::take(&mut self.records) {
            let called = self.from.wanted.things[&name].list.clone();
            if list.get("id").is_none() {
                let why = "a list needs the number that tells its records apart";
                self.made
                    .left_out
                    .insert(format!("{name} list"), why.into());
            } else if let Some(called) = called {
                lists.insert(called, list);
            }
        }
        let mut table = json!({
            "format": 1,
            "game": self.from.wanted.game,
            "table_version": 1,
            "ids": self.ids,
            "builds": {
                (self.from.answers.build.clone()): { "exe_version": "", "offsets": self.offsets },
            },
        });
        if !self.gameplay.is_empty() || !self.items.is_empty() {
            table["gameplay"] = json!({ "functions": self.gameplay, "items": self.items });
        }
        if !lists.is_empty() {
            table["records"] = Any::Object(lists);
        }
        self.made.table = table;
        self.made
    }
}

fn entry(owner: &str, value: ValueType, signatures: Vec<Any>, about: &str) -> Any {
    json!({
        "kind": "field_offset",
        "description": about,
        "signatures": signatures,
        "field": { "owner": decorate_type_name(owner), "type": value },
    })
}

/// Whether what was seen can be a value of this type.
fn can_be(seen: &crate::living::values::Field, value: ValueType) -> bool {
    use crate::living::values::Role;
    use ValueType::{Bool, Ptr, F32, F64};
    let fits = u32::from(seen.width) >= value.size().into();
    match seen.role {
        Role::Leftover | Role::Table | Role::Program => false,
        Role::Decimal => matches!(value, F32 | F64) && fits,
        Role::Pointer => value == Ptr,
        Role::Text | Role::List | Role::Own | Role::Letters => !matches!(value, F32 | F64 | Bool),
        _ => !matches!(value, F32 | F64 | Ptr) && fits,
    }
}

impl Read {
    /// Reads the value. `word` reads 8 bytes at an address, and `base` is where the program is.
    #[must_use]
    pub fn value(&self, base: u64, word: &dyn Fn(u64) -> Option<[u8; 8]>) -> Option<f64> {
        let mut bytes = word(base + self.global)?;
        if self.here {
            return Some(number(bytes, self.value));
        }
        for &step in self.steps.iter().chain([&self.offset]) {
            bytes = word(u64::from_le_bytes(bytes).checked_add(step.into())?)?;
        }
        Some(number(bytes, self.value))
    }

    /// Whether it is a whole number.
    #[must_use]
    pub fn whole(&self) -> bool {
        !matches!(self.value, ValueType::F32 | ValueType::F64)
    }
}

/// The value at the start of these bytes.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn number(b: [u8; 8], value: ValueType) -> f64 {
    match value {
        ValueType::I8 => i8::from_le_bytes([b[0]]).into(),
        ValueType::U8 | ValueType::Bool => b[0].into(),
        ValueType::I16 => i16::from_le_bytes([b[0], b[1]]).into(),
        ValueType::U16 => u16::from_le_bytes([b[0], b[1]]).into(),
        ValueType::I32 => i32::from_le_bytes([b[0], b[1], b[2], b[3]]).into(),
        ValueType::U32 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]).into(),
        ValueType::F32 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]).into(),
        ValueType::I64 => i64::from_le_bytes(b) as f64,
        ValueType::U64 | ValueType::Ptr => u64::from_le_bytes(b) as f64,
        ValueType::F64 => f64::from_le_bytes(b),
    }
}
