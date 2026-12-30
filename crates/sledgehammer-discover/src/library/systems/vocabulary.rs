//! What systems of games are usually called: a list that no game and no person has to give.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use crate::library::words_of;

/// The list that ships with this tool.
const LIST: &str = include_str!("vocabulary.json");
/// Fewest letters of a word that may stand at the start of a longer one: `monsterentry`.
const PREFIX: usize = 5;
/// Fewest letters behind it.
const REST: usize = 3;
/// Words that programs use everywhere. They name nothing by themselves.
const COMMON: &str = "\
    abstract accel access accessor action actions active actor add adapter all any apply args array \
    async attach attribute auto back base basic batch begin bind bit block body bool box bounds builder \
    byte call category cell change check child children class cleanup clear client clone close \
    code collection color command common colour comp comparator component components cond condition \
    container content constraint context control coord controller copy core count counter create creator current \
    custom data date default def define definition delegate delete deleter desc descr description descriptor \
    detail device dictionary direction dirty display draw dummy dynamic each edge edit element \
    empty enable end engine entity entry enum error event events exception exec execute executor \
    extension external extra factory feature field fields filter find finder first flag flags \
    flow for format frame free from func function functor game general generator generic get \
    global grid group guard handle handler has head header helper holder host id identifier \
    impl index info init initializer inner input insert instance int interface internal invoke \
    item iterator job key kind last layer left length less level library limit line link list \
    listener load loader local lock main make manager many map mapping mask master match max \
    mem member memory message meta method min misc mode model modifier modify module monitor \
    move multi mutable name native new next node none notify null num number obj object \
    observer off offset on op open operation operator option options order out output owner \
    pack pair param parameter parameters params parent part pass path pattern pending \
    play player point pointer policy pool pos position pre predicate prefix previous private process \
    processor profile program progress property protocol provider proxy ptr public queue range raw read reader \
    ready record rect ref reference register registry release remove render replace reply \
    request reset resolver resource response result return right role root row rule run \
    runtime save scale scene scope script section segment select selection selector self \
    semaphore send sequence set setter settings setup shape shared signal simple single size \
    slot sort source space spec special stack standard start state static status step stop \
    storage store string struct style sub support switch sync system systems table tag target \
    task temp template test text thing tick time timer token tool top trace track tracker \
    trait transaction transform transition tree trigger type types ui unit unknown update \
    updater use user util utils validator value values var variable variant vec version view \
    virtual visitor volatile wait weak with wrapper write writer zone";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    #[allow(dead_code)]
    schema: String,
    shown: Vec<String>,
    machinery: Vec<String>,
    /// Terms that mean something else than the words in them.
    other: Vec<String>,
    systems: Vec<Usual>,
}

/// A system that many games have.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usual {
    /// A short name for programs, such as `relationships`.
    pub id: String,
    /// What people call it.
    pub name: String,
    /// What it is.
    pub about: String,
    /// Words that name it by themselves.
    pub words: Vec<String>,
    /// Words that can also mean something else.
    #[serde(default)]
    pub weak: Vec<String>,
    /// What its things are often called in the texts of a game.
    #[serde(default)]
    pub texts: Vec<String>,
}

/// What a class is for, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The game itself, as far as the name tells.
    Game,
    /// It shows something on the screen.
    Shown,
    /// The machinery under the game: pictures, sound, files.
    Machinery,
}

/// A system that a name speaks of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Its place in [`Vocabulary::systems`].
    pub system: usize,
    /// The word is enough by itself.
    pub strong: bool,
    /// The word or words of the list.
    pub term: String,
}

/// The list, ready for looking names up.
pub struct Vocabulary {
    /// The systems.
    pub systems: Vec<Usual>,
    shown: HashSet<String>,
    machinery: HashSet<String>,
    common: HashSet<&'static str>,
    /// By the first word.
    terms: HashMap<String, Vec<Term>>,
    texts: Vec<(Vec<String>, usize)>,
    longest: Vec<(String, usize)>,
}

/// All words, the system if it speaks of one, and whether it is strong.
type Term = (Vec<String>, Option<usize>, bool);

fn split(text: &str) -> Vec<String> {
    text.split(' ').map(str::to_owned).collect()
}

/// Whether `word` is `asked`, or more than one of it.
fn is(word: &str, asked: &str) -> bool {
    word == asked
        || word.strip_suffix('s') == Some(asked)
        || word.strip_suffix("es") == Some(asked)
        || (word.strip_suffix("ies")).is_some_and(|w| asked.strip_suffix('y') == Some(w))
}

fn one_of(word: &str) -> String {
    match word.strip_suffix("ies") {
        Some(w) if w.len() > 2 => format!("{w}y"),
        _ if ["ss", "us", "is"].iter().any(|end| word.ends_with(end)) => word.to_owned(),
        _ => word.strip_suffix('s').unwrap_or(word).to_owned(),
    }
}

impl Vocabulary {
    /// The list of this tool.
    ///
    /// # Panics
    /// Never: a test reads the same list.
    #[must_use]
    pub fn new() -> Self {
        Self::with(&[])
    }

    /// The same, with systems that a framework's own list adds: a name, what it is, and words.
    ///
    /// # Panics
    /// Never: a test reads the same list.
    #[must_use]
    pub fn with(more: &[Usual]) -> Self {
        let mut list: List = serde_json::from_str(LIST).expect("the list is part of the program");
        for own in more {
            match list.systems.iter_mut().find(|s| s.id == own.id) {
                Some(known) => known.words.extend(own.words.iter().cloned()),
                None => list.systems.push(own.clone()),
            }
        }
        let (mut terms, mut texts, mut longest) = (HashMap::new(), Vec::new(), Vec::new());
        for (i, system) in list.systems.iter().enumerate() {
            let strong = system.words.iter().map(|w| (w, true));
            for (word, strong) in strong.chain(system.weak.iter().map(|w| (w, false))) {
                let words = split(word);
                if strong && words.len() == 1 && word.len() >= PREFIX {
                    longest.push((word.clone(), i));
                }
                let first = one_of(&words[0]);
                let all: &mut Vec<Term> = terms.entry(first).or_default();
                all.push((words, Some(i), strong));
            }
            texts.extend(system.texts.iter().map(|t| (split(t), i)));
        }
        for words in list.other.iter().map(|t| split(t)) {
            let all = terms.entry(one_of(&words[0])).or_default();
            all.push((words, None, true));
        }
        for all in terms.values_mut() {
            all.sort_by_key(|(words, _, strong)| (std::cmp::Reverse(words.len()), !strong));
        }
        longest.sort_by_key(|(word, _)| std::cmp::Reverse(word.len()));
        Self {
            systems: list.systems,
            shown: list.shown.into_iter().collect(),
            machinery: list.machinery.into_iter().collect(),
            common: COMMON.split_whitespace().collect(),
            terms,
            texts,
            longest,
        }
    }

    /// The place of a system.
    #[must_use]
    pub fn find(&self, id: &str) -> Option<usize> {
        self.systems.iter().position(|s| s.id == id)
    }

    /// Which systems some words speak of. A word that is part of a longer term counts for that
    /// one only.
    #[must_use]
    pub fn hits(&self, words: &[String]) -> Vec<Hit> {
        let mut out: Vec<Hit> = Vec::new();
        let mut add = |system, strong, term: String| {
            match out.iter_mut().find(|h| h.system == system) {
                Some(hit) if strong && !hit.strong => {
                    *hit = Hit {
                        system,
                        strong,
                        term,
                    }
                }
                Some(_) => {}
                None => out.push(Hit {
                    system,
                    strong,
                    term,
                }),
            };
        };
        let mut at = 0;
        while at < words.len() {
            let rest = &words[at..];
            let all = self.terms.get(&one_of(&rest[0]));
            let fits = |term: &Vec<String>| {
                term.len() <= rest.len() && term.iter().zip(rest).all(|(t, w)| is(w, t) || t == w)
            };
            let good: Vec<_> = (all.into_iter().flatten()).filter(|t| fits(&t.0)).collect();
            let len = good.first().map_or(0, |t| t.0.len());
            for (term, system, strong) in good.iter().filter(|t| t.0.len() == len) {
                if let Some(system) = system {
                    add(*system, *strong, term.join(" "));
                }
            }
            if len == 0 {
                let word = &rest[0];
                let start =
                    |w: &String| word.len() >= w.len() + REST && word.starts_with(w.as_str());
                if let Some((term, system)) = self.longest.iter().find(|(w, _)| start(w)) {
                    add(*system, true, term.clone());
                }
            }
            at += len.max(1);
        }
        out
    }

    /// Which systems a text of the game speaks of: `Iron Sword` of combat.
    #[must_use]
    pub fn text_hits(&self, text: &str) -> Vec<usize> {
        let words = words_of(text);
        let has = |term: &Vec<String>| {
            words
                .windows(term.len())
                .any(|w| w.iter().zip(term).all(|(w, t)| is(w, t)))
        };
        let mut out: Vec<usize> = (self.texts.iter())
            .filter(|t| has(&t.0))
            .map(|t| t.1)
            .collect();
        out.extend(
            self.hits(&words)
                .into_iter()
                .filter(|h| h.strong)
                .map(|h| h.system),
        );
        out.sort_unstable();
        out.dedup();
        out
    }

    /// What a class with these words in its name is for.
    #[must_use]
    pub fn part(&self, words: &[String]) -> Part {
        let has = |all: &HashSet<String>| {
            words
                .iter()
                .any(|w| all.contains(w) || all.contains(&one_of(w)))
        };
        if has(&self.shown) {
            Part::Shown
        } else if has(&self.machinery) {
            Part::Machinery
        } else {
            Part::Game
        }
    }

    /// Whether a word says nothing about the game.
    #[must_use]
    pub fn is_common(&self, word: &str) -> bool {
        let one = one_of(word);
        word.len() < 4
            || word.chars().any(|c| !c.is_alphabetic())
            || [word, &one].iter().any(|w| {
                self.common.contains(w) || self.shown.contains(*w) || self.machinery.contains(*w)
            })
    }
}

impl Default for Vocabulary {
    fn default() -> Self {
        Self::new()
    }
}

/// A word without its plural.
pub(super) fn singular(word: &str) -> String {
    one_of(word)
}
