//! What was done for one build of a game, and what comes next.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::ids::{Made, Trust};
use super::join::Candidates;
use super::numbers::Numbers;
use super::traces::Walk;
use super::{Answers, Need, Wanted};

/// Schema of [`State`].
pub const STATE_SCHEMA: &str = "sledgehammer.library/1";
/// How often a step that failed is tried again by itself.
const TRIES: u32 = 2;

/// Everything about one build that has to outlive a run. It holds paths of one PC: keep it
/// private.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// Always [`STATE_SCHEMA`].
    pub schema: String,
    /// The folder of the game.
    pub folder: PathBuf,
    /// The program file.
    pub exe: PathBuf,
    /// Its SHA-256.
    pub build: String,
    /// Steps by their name.
    #[serde(default)]
    pub steps: BTreeMap<String, Done>,
    /// The code of the program cannot be read from its file.
    #[serde(default)]
    pub scrambled: bool,
    /// Why nothing may look at the running game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_refused: Option<String>,
    /// Process IDs of the starts of the game that a map was made of.
    #[serde(default)]
    pub starts: Vec<u32>,
    /// How often functions were let save with numbers from the screen at hand.
    #[serde(default)]
    pub saves_tried: u32,
    /// How often they were let save to tell apart places that show the same number.
    #[serde(default)]
    pub ties_tried: u32,
    /// Numbers that the screen showed and the game had at the place of an ID.
    #[serde(default)]
    pub on_screen: BTreeMap<String, Vec<String>>,
    /// Bind direct readings to the exact owner, answer, and read path used.
    /// Old, unbound readings must be checked again before they can count.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub screen_bindings: BTreeMap<String, String>,
    /// Places of values without a name that had what the screen showed.
    #[serde(default)]
    pub numbers: BTreeMap<String, Numbers>,
    /// Dispositions for every label, including those the framework did not request.
    /// Index by process start within this build. A copy is not another trial.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub played: BTreeMap<u64, Played>,
    /// Things that were found by letting them walk and stand, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub walks: BTreeMap<String, Walk>,
}

/// One private recording. The digest identifies immutable learned content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Played {
    /// Digest of the parsed, canonical report.
    pub sha256: String,
    /// Raw label to import disposition.
    pub labels: BTreeMap<String, String>,
}

/// How a step ended.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Done {
    /// What came of it.
    pub outcome: Outcome,
    /// A few words about it. No names of the game.
    pub note: String,
    /// How long it took.
    pub seconds: f32,
    /// How often it failed.
    #[serde(default)]
    pub failed: u32,
}

/// What came of a step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It found something.
    Found,
    /// It ran to its end and there was nothing.
    #[default]
    Nothing,
    /// It did not run to its end.
    Failed,
}

/// A list of names that stands ready in the program file. No game has to run for it.
pub const NAMES_IN_PROGRAM: &str = "names-in-program";
/// The game's own list of names, read from its data. The menu is enough for it, and it works
/// for a game whose code cannot be read.
pub const NAMES_IN_DATA: &str = "names-in-data";
/// The list as the objects in the game know it. It knows more, and needs readable code.
pub const TYPES_IN_MEMORY: &str = "types-in-memory";
/// The first map of the world.
pub const WORLD: &str = "world";
/// The map after another start.
pub const WORLD_AGAIN: &str = "world-again";
/// The step that lets functions save and load in a copy of the running game.
pub const SAVES: &str = "saves";

/// How the game is right now, as far as the caller tells.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Now {
    /// Its process, when it runs.
    pub pid: Option<u32>,
    /// A save is loaded.
    pub loaded: bool,
}

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Do {
    /// This step can run now.
    #[serde(skip)]
    Run(&'static str),
    /// Resume the slower steps after a time-sensitive movement observation.
    Resume,
    /// Start the game and load a save.
    StartGame,
    /// The game runs. Load a save.
    LoadSave,
    /// Decide what is what.
    Answer,
    /// End the game, start it again and load a save.
    RestartGame,
    /// Compare numbers with the screen.
    CompareScreen,
    /// Everything that this tool can do is done.
    Merge,
}

/// What comes next, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Next {
    /// What to do.
    #[serde(rename = "do")]
    pub what: Do,
    /// In words.
    pub text: String,
    /// What it is about: names of the framework's list.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub about: Vec<String>,
    /// Values that the screen is the shortest way to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub by_screen: Vec<String>,
    /// Things that are found by letting them walk and stand.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub by_moving: Vec<String>,
    /// Wanted things that nothing speaks for yet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nothing: Vec<String>,
    /// Steps that found nothing or failed, and what to do about each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trouble: Vec<String>,
}

/// What to do when a step found nothing.
fn help(step: &str) -> &'static str {
    match step {
        "types-in-file" => {
            "Usual. The list in the running game's memory, which comes later, often has more"
        }
        NAMES_IN_PROGRAM => "Usual. Most games only make the list when they start",
        "class-names" => "Usual for a program that was built without them",
        "own-names" => "Usual. Functions then come from `goals`, see the skill",
        SAVES => {
            "The game may save on another thread, or only the menu can. Then follow it in the \
             running game, see docs/MARKED-SAVES.md"
        }
        TYPES_IN_MEMORY => "Usual. The list in the data is enough when that step found one",
        NAMES_IN_DATA => {
            "This game keeps no list of names that the tool knows. Things then have no names: take them \
             by their numbers and ties (`living-world show`), and the player's values by \
             --shown"
        }
        _ => "Look at the log beside the report. When the cause is gone, do it with --again",
    }
}

impl State {
    /// Steps without a result, each with what to do.
    #[must_use]
    pub fn trouble(&self) -> Vec<String> {
        let bad = self
            .steps
            .iter()
            .filter(|(_, d)| d.outcome != Outcome::Found);
        bad.map(|(step, d)| {
            let help = match d.outcome {
                Outcome::Failed => help(""),
                _ => help(step),
            };
            format!("{step}: {}. {help}", d.note.trim_end_matches('.'))
        })
        .collect()
    }

    /// Whether a step is over: it ended, or it failed often enough.
    #[must_use]
    pub fn is_over(&self, step: &str) -> bool {
        let done = self.steps.get(step);
        done.is_some_and(|d| d.outcome != Outcome::Failed || d.failed >= TRIES)
    }

    /// Whether a step found something.
    #[must_use]
    pub fn found(&self, step: &str) -> bool {
        let done = self.steps.get(step);
        done.is_some_and(|d| d.outcome == Outcome::Found)
    }

    /// Writes down how a step ended.
    pub fn ended(&mut self, step: &str, outcome: Outcome, note: String, seconds: f32) {
        let done = self.steps.entry(step.into()).or_default();
        done.failed += u32::from(outcome == Outcome::Failed);
        done.outcome = outcome;
        done.note = note;
        done.seconds = seconds;
    }

    /// What comes next. `made` is what the answers so far give.
    #[must_use]
    pub fn next(&self, wanted: &Wanted, answers: &Answers, made: &Made, now: Now) -> Next {
        Next {
            trouble: self.trouble(),
            ..self.step(wanted, answers, made, now)
        }
    }

    fn step(&self, wanted: &Wanted, answers: &Answers, made: &Made, now: Now) -> Next {
        let live = self.live_refused.is_none();
        let types = self.scrambled || self.is_over(TYPES_IN_MEMORY);
        if live && !(self.is_over(NAMES_IN_DATA) && types && self.is_over(WORLD)) {
            let Some(_) = now.pid else {
                return say(
                    Do::StartGame,
                    "Start the game, load a save in a place with many people, such as a town, \
                     and let time run. Then run this again with --loaded.",
                );
            };
            if !self.is_over(NAMES_IN_DATA) {
                return run(NAMES_IN_DATA);
            }
            if !now.loaded {
                return say(
                    Do::LoadSave,
                    "The game runs. Load a save in a place with many people and let time run. \
                     Then run this again with --loaded.",
                );
            }
            return run(if types { WORLD } else { TYPES_IN_MEMORY });
        }
        // The game may just have been started again for this. It should not wait for answers.
        let map = self.found(WORLD);
        let again = now.pid.is_some_and(|pid| !self.starts.contains(&pid));
        if live && map && now.loaded && again && !self.is_over(WORLD_AGAIN) {
            return run(WORLD_AGAIN);
        }
        // Numbers from the screen prove more, so this waits for them until the second start.
        let asked = wanted.functions.iter();
        let asked = asked
            .filter(|(id, f)| f.role().is_some() && !answers.has(id))
            .count()
            > 0;
        let looked = now.loaded && self.is_over(WORLD_AGAIN) && !self.is_over(SAVES);
        if live && map && asked && looked && !self.scrambled {
            return run(SAVES);
        }
        let open = open(wanted, answers);
        if !open.is_empty() {
            return Next {
                what: Do::Answer,
                text: "Read candidates.md, decide what each of these is, and write it into \
                       answers.json with the reason. Put what the game does not have under \
                       \"none\". A number of the player that has no name is found by what the \
                       screen shows: pass it as --shown <id>=<number>, and again when it is \
                       another. That also tells which thing is the player."
                    .into(),
                about: open,
                by_screen: Vec::new(),
                by_moving: Vec::new(),
                nothing: Vec::new(),
                trouble: Vec::new(),
            };
        }
        if live && map && !self.is_over(WORLD_AGAIN) {
            return say(
                Do::RestartGame,
                "End the game, start it again, load a save and run this with --loaded. That \
                 shows which ways to the player and the people hold.",
            );
        }
        let unseen: Vec<String> = (made.reads.keys())
            .filter(|id| {
                made.proofs
                    .get(*id)
                    .is_none_or(|p| p.trust() != Trust::Proven)
            })
            .cloned()
            .collect();
        if live && map && !unseen.is_empty() {
            return Next {
                what: Do::CompareScreen,
                text: "Read these numbers from the game's screen and pass each as \
                       --shown <id>=<number>, while the game still shows it. Do it twice, with \
                       another number the second time. What the screen never shows can stay as \
                       it is."
                    .into(),
                about: unseen,
                by_screen: Vec::new(),
                by_moving: Vec::new(),
                nothing: Vec::new(),
                trouble: Vec::new(),
            };
        }
        say(
            Do::Merge,
            "Everything that can be found this way is in ids.json. Read report.md, and add the \
             IDs to the framework's table.",
        )
    }
}

impl Next {
    /// Asks again for the answers that a copy of the game contradicts.
    #[must_use]
    pub fn asking_again(mut self, wrong: Vec<String>) -> Self {
        if wrong.is_empty() || !matches!(self.what, Do::Answer | Do::Merge) {
            return self;
        }
        if self.what == Do::Merge {
            self.what = Do::Answer;
            self.text = "In a copy of the game another function did this with the save than your \
                         answer says. Read candidates.md and correct answers.json."
                .into();
        }
        self.about.extend(wrong);
        self
    }

    /// Tells what can be decided now from what has to wait.
    #[must_use]
    pub fn sorted(
        mut self,
        found: &Candidates,
        wanted: &Wanted,
        numbers: &BTreeMap<String, Numbers>,
        walks: &BTreeMap<String, Walk>,
    ) -> Self {
        // A motion request returns immediately after observing the move. Do
        // not expose the internal, non-serializable Run variant to the caller.
        if let Do::Run(step) = self.what {
            self.what = Do::Resume;
            self.text = format!("Run again without --walks or --stands to continue with {step}.");
        }
        if self.what != Do::Answer {
            return self;
        }
        for name in std::mem::take(&mut self.about) {
            let sure = numbers.get(&name).is_some_and(|n| n.best().is_some());
            // What the screen showed can lead to a thing that has no name.
            let led = wanted.things.contains_key(&name)
                && numbers.iter().any(|(id, n)| {
                    wanted.values.get(id).is_some_and(|v| v.of == name) && !n.led_by().is_empty()
                });
            let sure = sure || walks.get(&name).is_some_and(|w| w.best().is_some());
            let some = found.things.get(&name).is_some_and(|c| !c.is_empty())
                || found.values.get(&name).is_some_and(|c| !c.is_empty())
                || found.functions.get(&name).is_some_and(|c| !c.is_empty());
            let value = wanted.values.get(&name);
            if some || sure || led {
                self.about.push(name);
            } else if value.is_some_and(|v| wanted.things[&v.of].one) {
                self.by_screen.push(name);
            } else if (wanted.things.get(&name)).is_some_and(|t| t.one && t.moves == Some(true)) {
                self.by_moving.push(name);
            } else {
                self.nothing.push(name);
            }
        }
        if self.about.is_empty() {
            self.text = if self.by_screen.is_empty() && !self.by_moving.is_empty() {
                "No name fits, so let what is left walk and stand, as told below."
            } else if self.by_screen.is_empty() {
                "Nothing speaks for any place of what is left. Put it under \"none\" in \
                 answers.json, each with the reason."
            } else {
                "No name fits, so begin with the screen. Take the values that it shows as a \
                 number or a time, pass each as --shown <id>=<number>, and again when it is \
                 another. That also tells which thing is the player."
            }
            .into();
        }
        self
    }
}

fn say(what: Do, text: &str) -> Next {
    Next {
        what,
        text: text.into(),
        about: Vec::new(),
        by_screen: Vec::new(),
        by_moving: Vec::new(),
        nothing: Vec::new(),
        trouble: Vec::new(),
    }
}

fn run(step: &'static str) -> Next {
    say(Do::Run(step), "")
}

/// What has no answer and is more than good to have, what matters most first.
fn open(wanted: &Wanted, answers: &Answers) -> Vec<String> {
    let things = wanted.things.iter().map(|(n, t)| (t.need, 0, n));
    let values = wanted.values.iter().map(|(n, v)| (v.need, 1, n));
    let functions = wanted.functions.iter().map(|(n, f)| (f.need, 2, n));
    let mut all: Vec<_> = things.chain(values).chain(functions).collect();
    // A thing that leads to nothing needs no answer: its values are in the program's own data.
    all.retain(|(need, _, name)| {
        *need != Need::Nice && !answers.has(name) && !answers.in_program(wanted, name)
    });
    all.sort();
    all.into_iter().map(|(_, _, name)| name.clone()).collect()
}

/// The report for the person: what is in the table, and how far each entry can be trusted.
/// It has only names of the framework's list.
#[must_use]
pub fn report(state: &State, wanted: &Wanted, made: &Made) -> String {
    use std::fmt::Write as _;

    let mut out = format!("# Address library for `{}`\n\n", wanted.game);
    let count = |trust: Trust| made.proofs.values().filter(|p| p.trust() == trust).count();
    let _ = writeln!(
        out,
        "{} IDs: {} proven, {} at a proven place, {} leads. {} wanted entries are not in it.\n",
        made.proofs.len(),
        count(Trust::Proven),
        count(Trust::PlaceProven),
        count(Trust::Lead),
        (made.left_out.keys())
            .filter(|id| {
                wanted.values.contains_key(*id)
                    || wanted.functions.contains_key(*id)
                    || wanted.things.contains_key(*id)
            })
            .count()
    );
    let must = |n: &Need| *n == Need::Must;
    let missing: Vec<&String> = (made.left_out.keys())
        .filter(|id| {
            wanted.values.get(*id).is_some_and(|v| must(&v.need))
                || wanted.functions.get(*id).is_some_and(|f| must(&f.need))
                || wanted.things.get(*id).is_some_and(|t| must(&t.need))
                || wanted
                    .things
                    .values()
                    .any(|t| t.root == **id && must(&t.need))
        })
        .collect();
    if !missing.is_empty() {
        let names: Vec<String> = missing.iter().map(|n| format!("`{n}`")).collect();
        let _ = writeln!(
            out,
            "**Missing, and nothing works without them:** {}\n",
            names.join(", ")
        );
    }
    for (trust, title) in [
        (
            Trust::Proven,
            "Proven: the running game had the numbers that its screen showed",
        ),
        (
            Trust::PlaceProven,
            "At a proven place, and what it means is somebody's judgement",
        ),
        (
            Trust::Lead,
            "Leads: try them in the game before anything relies on them",
        ),
    ] {
        let mut rows = made
            .proofs
            .iter()
            .filter(|(_, p)| p.trust() == trust)
            .peekable();
        if rows.peek().is_none() {
            continue;
        }
        let _ = writeln!(out, "## {title}\n\n| ID | Rests on |\n| --- | --- |");
        for (id, proof) in rows {
            let mut on = Vec::new();
            if proof.named {
                on.push("the game's own name".to_owned());
            }
            if proof.seen {
                on.push("seen in memory".into());
            }
            on.extend(proof.in_copy.clone());
            match (proof.function, proof.signatures) {
                (_, 0) => on.push("no signature, so for this version only".into()),
                (true, n) => on.push(format!("{n} signature(s), which prove no meaning")),
                (false, 1) => on.push("code, one signature".into()),
                (false, n) => on.push(format!("code, {n} signatures")),
            }
            match proof.restart {
                Some(true) => on.push("the same after a restart".into()),
                Some(false) => on.push("**another way after a restart**".into()),
                None => {}
            }
            match proof.on_screen.len() {
                0 => {}
                n => on.push(format!("{n} number(s) from the screen")),
            }
            let _ = writeln!(out, "| `{id}` | {} |", on.join(", "));
        }
        out.push('\n');
    }
    if !made.left_out.is_empty() {
        let _ = writeln!(out, "## Not in the table\n\n| What | Why |\n| --- | --- |");
        for (id, why) in &made.left_out {
            let _ = writeln!(
                out,
                "| `{id}` | {} |",
                why.replace('|', "/").replace('\n', " ")
            );
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "## Steps\n\n| Step | Result | Seconds |\n| --- | --- | --- |"
    );
    for (name, done) in &state.steps {
        let outcome = format!("{:?}", done.outcome).to_lowercase();
        let _ = writeln!(
            out,
            "| {name} | {outcome}: {} | {:.0} |",
            done.note, done.seconds
        );
    }
    if let Some(why) = &state.live_refused {
        let _ = writeln!(out, "\nThe running game was not looked at: {why}");
    }
    out
}
