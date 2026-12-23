//! `goals watch marked`: from the numbers of a marked save to the code that changes them.
//!
//! The developer edits a save so that it holds unmistakable numbers, loads it, and names them.
//! One search finds where the game keeps them and what kind of object that is. Watchpoints go
//! on the likeliest places, the developer changes a number by playing, and the instruction
//! that wrote it is reported and, for a mark with a goal, promoted like any watched hit: the
//! goal becomes observed live, and approving it stays a person's decision.
//!
//! When a number changes and none of the watched places did, the search was wrong about where
//! it is kept. The places that held the mark are read again, and those that took part in the
//! change are watched for the next one.
//!
//! Games keep copies of a number for the screen, and code that writes them on every frame
//! whether they changed or not. When only such code was seen, the other places that changed
//! are watched before it is taken for an answer.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_index::{
    marked_save::{plausible_change, Group, Mark, MarkedReport, Moved, Place, Shape},
    project,
    watch_observation::validate_id,
    watch_promote::{
        promote_watchpoint_hit, Access, AccessForm, WatchKind, WatchValueType, WATCH_SLOTS,
    },
};
use sledgehammer_scan::{rtti::undecorate_type_name, PeImage, TargetKind};

use super::{ensure_live_dir, WatchClient, WatchPromoteParams};

/// The last outcome, in `<project>/live/`.
pub const MARKED_SAVE_FILE: &str = "marked-save.json";
/// Schema of that file.
pub const MARKED_SAVE_SCHEMA: &str = "sledgehammer.marked-save/1";

/// Rounds between two looks at the places that are not watched.
const LOOK_EVERY: u32 = 6;
/// Rounds to wait after the first change, for the other code that one action runs.
const SETTLE: u32 = 2;
/// Most watchpoints for places that changed unwatched: the likeliest place keeps one.
const FOR_MOVED: usize = WATCH_SLOTS - 1;

/// What to look for and how long to wait.
#[derive(Debug, Clone)]
pub struct MarkedParams {
    /// The numbers the save was edited to hold.
    pub marks: Vec<Mark>,
    /// Goals to promote the finds to, by mark. A goal that does not exist is added.
    pub goals: BTreeMap<String, String>,
    /// How long to wait for the next change.
    pub wait: Duration,
    /// Time between two looks at the watchpoints.
    pub poll: Duration,
}

/// An instruction that wrote a marked number.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Writer {
    /// Where the instruction is.
    pub insn_rva: String,
    /// The instruction.
    pub text: String,
    /// The function it is in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fn_rva: Option<String>,
    /// That function's name, when the project has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fn_name: Option<String>,
    /// The functions that called it, the nearest first.
    pub callers: Vec<String>,
    /// How it addressed the number.
    pub form: AccessForm,
    /// The class of the object, when the game module has a name for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// The field, for an object.
    pub offset: String,
    /// How often it wrote.
    pub count: u64,
    /// How often that changed the number.
    pub changes: u64,
    /// It writes the number all the time and it seldom changes: most likely it keeps a copy
    /// up to date.
    pub refreshes: bool,
    /// The number before the last change.
    pub from: f64,
    /// The number after it.
    pub to: f64,
}

/// The code behind one mark.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Find {
    /// The mark.
    pub mark: String,
    /// The instruction that changed it first. What copies the number comes after it.
    pub writer: Writer,
    /// Other instructions that changed the number at the same time, or a copy of it.
    pub others: Vec<Writer>,
    /// Marks kept in the same field of the same class, which this code probably changes too.
    pub same_kind: Vec<String>,
    /// The goal it was promoted to, as `goals watch promote` reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promoted: Option<Value>,
    /// Why it was not promoted to its goal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_promoted: Option<String>,
}

/// A mark without a find.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotFound {
    /// The mark.
    pub mark: String,
    /// What happened to it.
    pub why: String,
}

/// What `goals watch marked` found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MarkedOutcome {
    /// Always [`MARKED_SAVE_SCHEMA`].
    pub schema: String,
    /// The game build.
    pub build: String,
    /// Where the marks are, and what they have in common.
    pub search: MarkedReport,
    /// The code found, in the order it was seen.
    pub finds: Vec<Find>,
    /// The marks that were waited for in vain.
    pub not_found: Vec<NotFound>,
    /// What ended the watch early, such as the game being closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

/// One row of the game's list of hits.
#[derive(Debug, Deserialize)]
struct HitRow {
    slot: usize,
    count: u64,
    changes: u64,
    order: u64,
    #[serde(default)]
    functions: Vec<Option<u32>>,
    last_bits: u64,
    old_bits: u64,
    #[serde(default)]
    access: Option<Access>,
}

impl HitRow {
    /// Whether the code writes the number over and over while it stays the same.
    fn refreshes(&self) -> bool {
        self.count > 4 * self.changes + 4
    }
}

/// A mark that is waited for.
struct Target {
    /// Its position in the list of marks.
    mark: usize,
    was: f64,
    /// Places to try before those of the search.
    first: Vec<Place>,
    /// Places that changed unwatched and had their turn.
    tried: BTreeSet<u64>,
    /// Places written too often to stay watched.
    too_busy: BTreeSet<u64>,
    /// Code that only keeps a copy up to date, for when nothing better is found.
    copy: Option<Vec<Change>>,
    /// The developer was told about a change that no watchpoint saw.
    told: bool,
    /// The number turned out to be 8 bytes wide.
    widened: bool,
}

/// A watchpoint: which target it is for, by position, and where.
type Armed = (usize, Place);

/// A write that changed a watched number: which target it is for, where, and the hit.
type Change = (usize, Place, HitRow);

/// One look at the watchpoints.
struct Look {
    changes: Vec<Change>,
    /// The watchpoints that went off too often and were taken off, by position.
    too_busy: Vec<usize>,
}

/// What a look at the unwatched places of the targets says to do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Elsewhere {
    /// Places changed that were not watched: watch them.
    Watch,
    /// A watched place changed and no hit says who did it: ask for another change.
    Missed,
}

impl WatchClient<'_> {
    /// Finds the marks in the running game, watches them while the developer plays, and
    /// promotes what it finds to the goals named in `params`. `say` gets a line of text
    /// whenever the developer should know or do something.
    ///
    /// # Errors
    /// Refuses marks and goals that cannot work before anything is searched, and fails when
    /// the game cannot be searched. Once watching, an error ends the watch and is reported in
    /// [`MarkedOutcome::stopped`] with what was found until then.
    pub fn marked(
        &mut self,
        params: &MarkedParams,
        say: &mut dyn FnMut(&str),
    ) -> Result<MarkedOutcome, String> {
        self.check_goals(params)?;
        say("Searching the game's memory for the marks.");
        let reply = self.ask(&json!({ "cmd": "marked", "marks": params.marks }))?;
        let search: MarkedReport =
            serde_json::from_value(reply).map_err(|e| format!("the game's answer: {e}"))?;
        if search.marks.len() != params.marks.len() {
            return Err("the game answered for other marks than were asked".into());
        }
        let mut outcome = MarkedOutcome {
            schema: MARKED_SAVE_SCHEMA.to_owned(),
            build: self.workspace.build().to_owned(),
            search,
            finds: Vec::new(),
            not_found: Vec::new(),
            stopped: None,
        };
        for mark in &outcome.search.marks {
            say(&format!("{}: {}", mark.name, places_text(mark.total)));
        }
        let mut targets = targets(params, &mut outcome)?;
        while !targets.is_empty() {
            match self.watch_round(params, &mut targets, &mut outcome, say) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    outcome.stopped = Some(e);
                    break;
                }
            }
        }
        for t in &mut targets {
            if let Some(copy) = t.copy.take() {
                let find = self.found(params, &params.marks[t.mark], copy, &outcome.search);
                say(&found_line(&find));
                outcome.finds.push(find);
                continue;
            }
            outcome.not_found.push(NotFound {
                mark: params.marks[t.mark].name.clone(),
                why: if t.told {
                    "it changed, but no code in the game's main module was seen doing it"
                } else {
                    "no watched place changed while the game was played"
                }
                .into(),
            });
        }
        // The game may be gone, and with it the watchpoints.
        let _ = self.stop();
        if self.workspace.redact() {
            for group in &mut outcome.search.groups {
                group.class = group.class.take().map(|c| self.class_name(&c));
            }
        }
        self.save_outcome(&outcome)?;
        Ok(outcome)
    }

    /// Refuses goals that a watched field can never be evidence for, before the developer
    /// plays for nothing.
    fn check_goals(&mut self, params: &MarkedParams) -> Result<(), String> {
        let mut names = BTreeSet::new();
        for mark in &params.marks {
            mark.patterns().map(drop)?;
            if !names.insert(mark.name.as_str()) {
                return Err(format!("two marks are called '{}'", mark.name));
            }
        }
        if params.goals.is_empty() {
            return Ok(());
        }
        if self.workspace.exe_bytes().is_none() {
            return Err(
                "a mark with a goal needs --exe <game.exe>, to check the find against the file"
                    .into(),
            );
        }
        self.workspace.reload_goals()?;
        for (mark, id) in &params.goals {
            if !names.contains(mark.as_str()) {
                return Err(format!("goal '{id}' is for '{mark}', which is not a mark"));
            }
            validate_id(id)?;
            let Some(goal) = self.workspace.catalog_mut().get(id) else {
                continue;
            };
            let has_candidate = goal.candidate.as_ref().is_some_and(|c| c.rva.is_some());
            if goal.kind != TargetKind::FieldOffset
                && !(goal.kind == TargetKind::Function && has_candidate)
            {
                return Err(format!(
                    "goal '{id}' asks for a {}, and a marked save finds a field and the code \
                     that writes it; name another goal, or a new one",
                    goal.kind.as_str()
                ));
            }
        }
        Ok(())
    }

    /// Watches the likeliest places of the targets until one of them changes. `false` when
    /// nothing did, or nothing is left to watch.
    fn watch_round(
        &mut self,
        params: &MarkedParams,
        targets: &mut Vec<Target>,
        outcome: &mut MarkedOutcome,
        say: &mut dyn FnMut(&str),
    ) -> Result<bool, String> {
        let armed = deal(targets, &outcome.search);
        if armed.is_empty() {
            return Ok(false);
        }
        self.arm_places(&armed)?;
        let waiting: BTreeSet<&str> = armed
            .iter()
            .map(|(t, _)| params.marks[targets[*t].mark].name.as_str())
            .collect();
        say(&format!(
            "Watching. Now change this in the game: {}.",
            waiting.into_iter().collect::<Vec<_>>().join(", ")
        ));
        let started = Instant::now();
        let mut round = 0;
        while started.elapsed() < params.wait {
            std::thread::sleep(params.poll);
            round += 1;
            let mut look = self.look(&armed, targets)?;
            if look.changes.is_empty() && round % LOOK_EVERY == 0 {
                let all: Vec<usize> = (0..targets.len()).collect();
                let elsewhere = self.look_elsewhere(params, targets, &all, &armed)?;
                // The change may have come between the two questions.
                look = self.look(&armed, targets)?;
                match elsewhere.filter(|_| look.changes.is_empty()) {
                    Some(Elsewhere::Watch) => {
                        say("A number changed in a place that was not watched. Watching it now: change it once more.");
                        return Ok(true);
                    }
                    Some(Elsewhere::Missed) => {
                        say("A number changed before it could be watched. Change it once more.");
                    }
                    None => {}
                }
            }
            if look.changes.is_empty() {
                if look.too_busy.is_empty() {
                    continue;
                }
                for slot in look.too_busy {
                    let (t, place) = &armed[slot];
                    targets[*t].too_busy.insert(place.addr);
                }
                say("A place that is written too often to be watched is left out.");
                return Ok(true);
            }
            std::thread::sleep(params.poll * SETTLE);
            let mut changes = self.look(&armed, targets)?.changes;
            self.save_session()?;
            let mut done: BTreeSet<usize> = changes.iter().map(|c| c.0).collect();
            for &t in &done.clone() {
                let mark = &params.marks[targets[t].mark];
                let here: Vec<Change> = changes.extract_if(.., |c| c.0 == t).collect();
                if self.is_wider(params, mark, &here[0].1, &here[0].2) && !targets[t].widened {
                    targets[t].widened = true;
                    targets[t].first = vec![Place {
                        ty: WatchValueType::I64,
                        ..here[0].1.clone()
                    }];
                    done.remove(&t);
                    say(&format!(
                        "The game keeps {} in 8 bytes. Change it once more.",
                        mark.name
                    ));
                    continue;
                }
                if here[0].2.refreshes()
                    && targets[t].copy.is_none()
                    && self.look_elsewhere(params, targets, &[t], &armed)? == Some(Elsewhere::Watch)
                {
                    targets[t].copy = Some(here);
                    done.remove(&t);
                    say(&format!(
                        "The code that was seen only keeps a copy of {} up to date, and other \
                         places changed with it. Watching those: change it once more.",
                        mark.name
                    ));
                    continue;
                }
                let find = self.found(params, mark, here, &outcome.search);
                say(&found_line(&find));
                outcome.finds.push(find);
            }
            // The same field of the same class is the same code: only a goal needs its own hit.
            let covered: BTreeSet<&str> = outcome
                .finds
                .iter()
                .flat_map(|f| f.same_kind.iter().map(String::as_str))
                .filter(|m| !params.goals.contains_key(*m))
                .collect();
            let mut position = 0;
            targets.retain(|t| {
                position += 1;
                !done.contains(&(position - 1))
                    && !covered.contains(params.marks[t.mark].name.as_str())
            });
            return Ok(true);
        }
        Ok(false)
    }

    fn arm_places(&mut self, armed: &[Armed]) -> Result<(), String> {
        let places: Vec<(u64, WatchValueType)> =
            armed.iter().map(|(_, p)| (p.addr, p.ty)).collect();
        self.arm_specs(&places, WatchKind::Write).map(|_| ())
    }

    /// The writes that changed a watched number, by target, in the order they came: a copy is
    /// made after the change. Code that seems to keep a copy up to date comes last. A write
    /// that leaves the number as it is does not count: some games copy everything on every
    /// frame.
    fn look(&mut self, armed: &[Armed], targets: &[Target]) -> Result<Look, String> {
        let reply = self.ask(&json!({ "cmd": "hits" }))?;
        self.record_hits_from_reply(&reply);
        let rows: Vec<HitRow> = serde_json::from_value(reply["hits"].clone())
            .map_err(|e| format!("the game's hits: {e}"))?;
        let mut changes: Vec<Change> = rows
            .into_iter()
            .filter(|row| row.changes > 0)
            .filter_map(|row| {
                let (t, place) = armed.get(row.slot)?;
                let was = targets[*t].was;
                // The number was the mark, or not far from it after a few writes.
                let believable = |bits: u64| {
                    let v = place.ty.decode_bits(bits);
                    near(was, v) || plausible_change(was, v)
                };
                (believable(row.old_bits) && believable(row.last_bits))
                    .then(|| (*t, place.clone(), row))
            })
            .collect();
        changes.sort_by_key(|(t, _, row)| (*t, row.refreshes(), row.order));
        let too_busy = reply["state"]["over_budget"].as_array();
        let too_busy = too_busy.into_iter().flatten().filter_map(Value::as_u64);
        Ok(Look {
            changes,
            too_busy: too_busy
                .filter_map(|slot| usize::try_from(slot).ok())
                .filter(|slot| *slot < armed.len())
                .collect(),
        })
    }

    /// Reads the places of these targets again. Unwatched ones that took part in a change are
    /// put first for the next round.
    fn look_elsewhere(
        &mut self,
        params: &MarkedParams,
        targets: &mut [Target],
        which: &[usize],
        armed: &[Armed],
    ) -> Result<Option<Elsewhere>, String> {
        let mut out = None;
        for &t in which {
            let target = &mut targets[t];
            let name = &params.marks[target.mark].name;
            let reply = self.ask(&json!({ "cmd": "marked_moved", "mark": name }))?;
            let moved: Vec<Moved> = serde_json::from_value(reply["moved"].clone())
                .map_err(|e| format!("the game's answer: {e}"))?;
            let watched = |addr: u64| armed.iter().any(|(owner, p)| *owner == t && p.addr == addr);
            let (seen, unseen): (Vec<Place>, Vec<Place>) = changed_together(target.was, &moved)
                .into_iter()
                .partition(|p| watched(p.addr));
            let new: Vec<Place> = unseen
                .into_iter()
                .filter(|p| !target.tried.contains(&p.addr) && !target.too_busy.contains(&p.addr))
                .take(FOR_MOVED)
                .collect();
            if !new.is_empty() {
                target.tried.extend(new.iter().map(|p| p.addr));
                target.first = new;
                out = Some(Elsewhere::Watch);
            } else if !seen.is_empty() && !std::mem::replace(&mut target.told, true) {
                out = out.or(Some(Elsewhere::Missed));
            }
        }
        Ok(out)
    }

    /// Whether the instruction in the file writes 8 bytes where 4 were watched.
    fn is_wider(&self, params: &MarkedParams, mark: &Mark, place: &Place, row: &HitRow) -> bool {
        let Some((access, exe)) = row.access.as_ref().zip(self.workspace.exe_bytes()) else {
            return false;
        };
        if place.ty != WatchValueType::I32
            || mark.ty.is_some()
            || !place.addr.is_multiple_of(8)
            || !params.goals.contains_key(&mark.name)
        {
            return false;
        }
        PeImage::from_file_bytes(exe)
            .ok()
            .and_then(|image| {
                let build = self.workspace.build();
                let id = "marked.width";
                promote_watchpoint_hit(&image, build, id, None, access.insn_rva, "write", 1).ok()
            })
            .is_some_and(|o| o.width == 8)
    }

    /// Reports the writes of one mark, and promotes the first to its goal.
    fn found(
        &mut self,
        params: &MarkedParams,
        mark: &Mark,
        changes: Vec<Change>,
        search: &MarkedReport,
    ) -> Find {
        let group = changes[0].1.group.and_then(|g| search.groups.get(g));
        let same_kind = group
            .filter(|g| g.shape == Shape::SameField)
            .map(|g| g.marks.iter().filter(|m| **m != mark.name).cloned())
            .into_iter()
            .flatten()
            .collect();
        let ty = changes[0].1.ty;
        let insn = changes[0].2.access.as_ref().map(|a| a.insn_rva);
        // The same instruction has a row for each way it was called.
        let mut writers: Vec<Writer> = Vec::new();
        for (_, place, row) in &changes {
            let writer = self.writer(place, row);
            match writers.iter_mut().find(|w| w.insn_rva == writer.insn_rva) {
                Some(known) => {
                    known.count += writer.count;
                    known.changes += writer.changes;
                }
                None => writers.push(writer),
            }
        }
        let (mut promoted, mut not_promoted) = (None, None);
        if let Some(goal) = params.goals.get(&mark.name) {
            let done = insn
                .ok_or_else(|| "the instruction could not be read from the game".to_owned())
                .and_then(|insn| self.promote_to(goal, &mark.name, insn, ty));
            match done {
                Ok(v) => promoted = Some(v),
                Err(e) => not_promoted = Some(e),
            }
        }
        Find {
            mark: mark.name.clone(),
            writer: writers.remove(0),
            others: writers,
            same_kind,
            promoted,
            not_promoted,
        }
    }

    fn promote_to(
        &mut self,
        goal: &str,
        mark: &str,
        insn_rva: u32,
        ty: WatchValueType,
    ) -> Result<Value, String> {
        self.workspace.reload_goals()?;
        if self.workspace.catalog_mut().get(goal).is_none() {
            self.workspace.catalog_mut().add_custom_goal(
                Some(goal),
                mark,
                &format!("The number called {mark} in a marked save."),
                None,
                Some(TargetKind::FieldOffset),
            )?;
            self.workspace.save_goals()?;
        }
        self.promote(&WatchPromoteParams {
            goal_id: goal.to_owned(),
            insn_rva,
            owner_override: None,
            value_type_override: Some(ty),
            out_filename: None,
        })
    }

    fn writer(&self, place: &Place, row: &HitRow) -> Writer {
        let hex = |rva: u32| format!("0x{rva:X}");
        let mut functions = row.functions.iter().copied();
        let function = functions.next().flatten();
        let access = row.access.as_ref();
        Writer {
            insn_rva: access.map_or_else(|| "unknown".to_owned(), |a| hex(a.insn_rva)),
            text: access.map_or_else(String::new, |a| a.text.clone()),
            fn_rva: function.map(hex),
            fn_name: function.and_then(|f| self.workspace.label_for_rva(f)),
            callers: functions.flatten().map(hex).collect(),
            form: access.map_or(AccessForm::Other, |a| a.form),
            class: access
                .and_then(|a| a.class.as_deref())
                .map(|c| self.class_name(c)),
            offset: access.map_or_else(String::new, |a| format!("0x{:X}", a.offset)),
            count: row.count,
            changes: row.changes,
            refreshes: row.refreshes(),
            from: place.ty.decode_bits(row.old_bits),
            to: place.ty.decode_bits(row.last_bits),
        }
    }

    fn class_name(&self, decorated: &str) -> String {
        let clean = undecorate_type_name(decorated);
        if self.workspace.redact() {
            self.workspace.redact_text(&clean)
        } else {
            clean
        }
    }

    fn save_outcome(&self, outcome: &MarkedOutcome) -> Result<(), String> {
        let dir = ensure_live_dir(self.workspace.project_dir())?;
        let mut bytes = serde_json::to_vec_pretty(outcome).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        project::atomic(&dir.join(MARKED_SAVE_FILE), &bytes)
    }
}

/// The marks to wait for: those with a goal, or all of them when none has one. A mark that
/// cannot be watched goes to the outcome with the reason.
fn targets(params: &MarkedParams, outcome: &mut MarkedOutcome) -> Result<Vec<Target>, String> {
    let mut out = Vec::new();
    for (i, mark) in params.marks.iter().enumerate() {
        if !params.goals.is_empty() && !params.goals.contains_key(&mark.name) {
            continue;
        }
        let places = &outcome.search.marks[i];
        let why = if places.too_common {
            format!(
                "it stands in {} places; mark the save with a less common number",
                places.total
            )
        } else if places.places.is_empty() {
            "the game's memory does not hold it; the game may have changed it when it loaded the \
             save, or keep it in another form"
                .to_owned()
        } else {
            out.push(Target {
                mark: i,
                was: mark.number()?,
                first: Vec::new(),
                tried: BTreeSet::new(),
                too_busy: BTreeSet::new(),
                copy: None,
                told: false,
                widened: false,
            });
            continue;
        };
        outcome.not_found.push(NotFound {
            mark: mark.name.clone(),
            why,
        });
    }
    Ok(out)
}

/// Deals the watchpoints out: each target's likeliest place first, then the second of each.
/// Different targets can want one place, which is watched once.
fn deal(targets: &[Target], search: &MarkedReport) -> Vec<Armed> {
    // Those that changed unwatched come first, then the search's own order.
    let mut wanted: Vec<_> = targets
        .iter()
        .map(|t| t.first.iter().chain(&search.marks[t.mark].places))
        .collect();
    let mut out: Vec<Armed> = Vec::new();
    loop {
        let before = out.len();
        for (t, places) in wanted.iter_mut().enumerate() {
            let new = places.find(|p| {
                let taken = out.iter().any(|(_, o)| o.addr == p.addr);
                !taken && !targets[t].too_busy.contains(&p.addr)
            });
            if out.len() < WATCH_SLOTS {
                out.extend(new.map(|p| (t, p.clone())));
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// The places that most likely took part in one change: those whose new number is closest to
/// the mark, and among numbers about as close, the one that most places agree on. A game
/// often keeps a copy of a number for the screen.
fn changed_together(was: f64, moved: &[Moved]) -> Vec<Place> {
    let mut by_number: BTreeMap<u64, Vec<&Moved>> = BTreeMap::new();
    for m in moved {
        by_number.entry(m.now.to_bits()).or_default().push(m);
    }
    let closeness = |m: &Moved| {
        let part = (m.now - was).abs() / was.abs();
        [0.01, 0.1].iter().filter(|limit| part > **limit).count()
    };
    by_number
        .into_values()
        .filter(|places| closeness(places[0]) < 2)
        .min_by_key(|places| (closeness(places[0]), std::cmp::Reverse(places.len())))
        .into_iter()
        .flatten()
        .map(|m| Place {
            addr: m.addr,
            ty: m.ty,
            group: None,
        })
        .collect()
}

/// Whether `v` is the mark, as far as a 32-bit decimal number can hold it.
fn near(mark: f64, v: f64) -> bool {
    (mark - v).abs() <= mark.abs() * 1.0e-6
}

fn places_text(total: usize) -> String {
    match total {
        0 => "not in the game's memory".into(),
        1 => "in 1 place".into(),
        n => format!("in {n} places"),
    }
}

/// What to say as soon as something is found; [`sentence`] has the rest.
fn found_line(find: &Find) -> String {
    let w = &find.writer;
    let mark = &find.mark;
    format!(
        "Found the code behind {mark}: it went from {} to {}.",
        w.from, w.to
    )
}

/// One find in plain words.
#[must_use]
pub fn sentence(find: &Find) -> String {
    let w = &find.writer;
    let place = match (&w.class, w.form) {
        (Some(class), AccessForm::Field) => format!(", field {} of {class}", w.offset),
        (None, AccessForm::Field) => format!(", field {} of its object", w.offset),
        _ => String::new(),
    };
    let function = w
        .fn_rva
        .as_ref()
        .map(|f| format!(" in function {f}"))
        .unwrap_or_default();
    let times = match w.changes {
        0 | 1 => String::new(),
        n => format!(" (its last change of {n})"),
    };
    let mut out = format!(
        "{} went from {} to {}{times}, written at {}{function}{place}.",
        find.mark, w.from, w.to, w.insn_rva
    );
    if w.refreshes {
        out += " This code writes the number all the time, so it probably only keeps a copy of \
                it up to date. If the game may keep the number in parts, such as stacks of a \
                limited size, mark the save with a smaller one.";
    }
    if !find.others.is_empty() {
        let others: Vec<&str> = find.others.iter().map(|w| w.insn_rva.as_str()).collect();
        out += &format!(" After it, or a copy: {}.", others.join(", "));
    }
    if !find.same_kind.is_empty() {
        out += &format!(
            " The same code probably changes {}: the game keeps them in the same field of the \
             same class.",
            find.same_kind.join(", ")
        );
    }
    if let Some(p) = &find.promoted {
        let goal = p["goal_id"].as_str().unwrap_or_default();
        out += &match p["status"].as_str() {
            Some("observed_live") => {
                format!(" Goal {goal} is now observed live and waits for your approval.")
            }
            status => format!(
                " Goal {goal} has it, with status {}.",
                status.unwrap_or("?")
            ),
        };
    }
    if let Some(why) = &find.not_promoted {
        out += &format!(" It was not added to its goal: {why}.");
    }
    out
}

/// What the marks have in common, in plain words.
#[must_use]
pub fn group_sentence(group: &Group) -> String {
    let marks = group.marks.join(", ");
    let class = group
        .class
        .clone()
        .or_else(|| {
            group
                .vtable_rva
                .map(|t| format!("the class with table 0x{t:X}"))
        })
        .unwrap_or_else(|| "one class".into());
    match group.shape {
        Shape::SameField => format!(
            "{marks}: the same field ({:#X}) of objects of {class}",
            group.offset.unwrap_or(0)
        ),
        Shape::SameObject => format!("{marks}: different fields of one object of {class}"),
        Shape::Together => format!("{marks}: close together, in no object that was recognised"),
    }
}

#[cfg(test)]
mod tests;
