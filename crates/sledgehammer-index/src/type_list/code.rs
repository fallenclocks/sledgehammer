//! Lists that code builds at start-up: one function is called again and again, each time with
//! a higher number and another name, or with the hash of a name.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

use super::image::Image;
use super::kinds::{Kinds, Paths};
use super::{Doubt, Grade, Member, ProgramType, ProgramTypes, Source, Values};
use crate::values::{Call, Facts, Place, Target, Value, FOLLOWED};

/// Position of a function in the list of all.
pub(super) type Code = u32;

/// Numbers from here on are no places in an object.
const FARTHEST: i64 = 0x4_0000;
/// Types are smaller than this.
const LARGEST: i64 = 1 << 24;
/// Lists before a way to hand over members counts as one.
const FEWEST_LISTS: usize = 20;
/// Calls that are looked at to find out what one value can be.
const PATIENCE: u32 = 20_000;
/// Letters before a text that are looked at.
const LONGEST_FRONT: u32 = 16;
/// Entries that count up by one, as choices do and places do not.
const CHOICES: f64 = 0.6;

/// A function's text, and the instruction that takes it up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Word {
    pub at: u32,
    pub text: String,
    /// What stands before it when it starts inside a longer text.
    pub front: String,
}

/// One call that hands over a number that rises.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub at: u32,
    pub number: i64,
    /// The words between the call before and this one.
    words: Range<usize>,
}

/// The calls of one function that go the same way.
#[derive(Debug, Clone)]
pub(super) struct List {
    pub code: Code,
    pub entries: Vec<Entry>,
}

/// What a call goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum GoesTo {
    Function(u32),
    /// The function behind this offset of a class table.
    Slot(i64),
}

/// Calls with the number that each hands over.
type Run = Vec<(u32, i64)>;
/// The function that is called, and the argument that rises.
type Way = (u32, usize);
/// Which of the first arguments are null, known or not known.
type Pattern = [u8; 4];
/// A call's target, the argument that is a record, and another argument.
pub(super) type Role = (GoesTo, usize, usize);
/// The same for a size. The function is known by its address.
type SizeRole = (u32, usize, usize);

/// What a value is, whether a small function was written out in place or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Same {
    /// What stands in this global.
    Global(i64),
    /// What this function returns.
    Made(Code),
}

/// A type as the code makes it known.
#[derive(Debug, Clone)]
pub(super) struct Record {
    pub name: Option<Word>,
    pub size: i64,
    pub made: Code,
    pub kind: Option<Same>,
    pub parent: Option<i64>,
}

pub(super) struct Reader<'a> {
    pub image: &'a Image,
    pub facts: &'a [Facts],
    index: HashMap<u32, Code>,
    alias: HashMap<u32, u32>,
    pub callers: HashMap<u32, Vec<Code>>,
    pub words: Vec<Vec<Word>>,
    /// Global -> addresses that code puts there.
    globals: HashMap<i64, BTreeSet<i64>>,
    /// Address -> functions with words that mention it.
    mentions: HashMap<i64, Vec<Code>>,
    /// The addresses that each function with words takes up, sorted.
    addresses: Vec<Box<[i64]>>,
    pub records: BTreeMap<i64, Record>,
}

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_:.<>[]-".contains(&b)
}

/// The texts in data whose FNV-1a hash, of 64 or 32 bits, is one of `wanted`.
fn hashed(image: &Image, wanted: &HashSet<u64>) -> HashMap<u64, String> {
    let mut found = [HashMap::new(), HashMap::new()];
    let mut texts = 0_u64;
    for (_, bytes) in image.data() {
        let mut at = 0;
        while at < bytes.len() {
            if !(bytes[at].is_ascii_alphabetic() || bytes[at] == b'_') {
                at += 1;
                continue;
            }
            let length = bytes[at..].iter().take_while(|b| is_name(**b)).count();
            let text = &bytes[at..at + length];
            at += length;
            if !(2..=80).contains(&length) || bytes.get(at) != Some(&0) {
                continue;
            }
            texts += 1;
            let (mut long, mut short) = (0xcbf2_9ce4_8422_2325_u64, 0x811c_9dc5_u32);
            for &b in text {
                long = (long ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
                short = (short ^ u32::from(b)).wrapping_mul(0x0100_0193);
            }
            for (found, hash) in found.iter_mut().zip([long, u64::from(short)]) {
                if wanted.contains(&hash) {
                    found
                        .entry(hash)
                        .or_insert_with(|| String::from_utf8_lossy(text).into_owned());
                }
            }
        }
    }
    let [mut long, short] = found;
    // Short hashes meet by chance; they count when far more do than chance brings together.
    let short_wanted = wanted.iter().filter(|&&w| w <= u64::from(u32::MAX)).count() as u64;
    let chance = short_wanted.saturating_mul(texts) >> 32;
    if short.len() as u64 > 4 * chance + 8 {
        long.extend(short);
    }
    long
}

impl<'a> Reader<'a> {
    pub fn new(image: &'a Image, facts: &'a [Facts]) -> Self {
        let index = facts.iter().zip(0..).map(|(f, n)| (f.start, n)).collect();
        // A function that is one jump is the function it jumps to.
        let jumps = facts.iter().filter(|f| f.size == 1 && f.calls.len() == 1);
        let alias = jumps
            .filter_map(|f| match f.calls[0].target {
                Target::Direct(to) if to != f.start => Some((f.start, to)),
                _ => None,
            })
            .collect();
        let inside = |v: i64| (0..image.size() as i64).contains(&v);
        let large = facts.iter().flat_map(|f| &f.taken).filter(|t| !inside(t.1));
        let wanted: HashSet<u64> = large.flat_map(|t| both(t.1)).collect();
        let hashes = hashed(image, &wanted);
        let mut this = Reader {
            image,
            facts,
            index,
            alias,
            callers: HashMap::new(),
            words: Vec::new(),
            globals: HashMap::new(),
            mentions: HashMap::new(),
            addresses: Vec::new(),
            records: BTreeMap::new(),
        };
        this.words = facts.iter().map(|f| this.take_words(f, &hashes)).collect();
        for (code, f) in (0..).zip(facts) {
            let targets: BTreeSet<u32> = f.calls.iter().filter_map(|c| this.target(c)).collect();
            for to in targets {
                this.callers.entry(to).or_default().push(code);
            }
            let mut addresses = BTreeSet::new();
            if !this.words[code as usize].is_empty() {
                addresses.extend(f.taken.iter().map(|t| t.1).filter(|v| inside(*v)));
            }
            this.addresses.push(addresses.into_iter().collect());
            if this.words[code as usize].is_empty() {
                continue;
            }
            for store in &f.stores {
                if let (Some(to), Some(what)) =
                    (f.constant(Some(store.to)), f.constant(Some(store.what)))
                {
                    this.globals.entry(to).or_default().insert(what);
                }
            }
            for &value in &f.values {
                if let Value::Constant(c) = value {
                    if u32::try_from(c).is_ok_and(|c| image.is_data(c)) {
                        this.mentions.entry(c).or_default().push(code);
                    }
                }
            }
        }
        this
    }

    pub fn facts(&self, code: Code) -> &'a Facts {
        &self.facts[code as usize]
    }

    /// The number is an address that the function takes up. In a small program it can look
    /// like a size or a place.
    fn is_address(&self, code: Code, v: i64) -> bool {
        self.addresses[code as usize].binary_search(&v).is_ok()
    }

    /// The function that a call goes to.
    pub fn target(&self, call: &Call) -> Option<u32> {
        let Target::Direct(mut to) = call.target else {
            return None;
        };
        for _ in 0..6 {
            match self.alias.get(&to) {
                Some(&next) => to = next,
                None => break,
            }
        }
        Some(to)
    }

    /// The function that starts at `at`.
    pub fn at(&self, at: u32) -> Option<Code> {
        self.index.get(&at).copied()
    }

    /// The text that a number stands for.
    fn word(&self, v: i64, hashes: &HashMap<u64, String>) -> Option<(String, String)> {
        if let Some(text) = both(v).into_iter().find_map(|h| hashes.get(&h)) {
            return Some((text.clone(), String::new()));
        }
        self.text(v)
    }

    /// What a call goes to, when that can be told. A call through a class table is known by its
    /// slot.
    pub fn goes_to(&self, call: &Call) -> Option<GoesTo> {
        match call.target {
            Target::Direct(_) => self.target(call).map(GoesTo::Function),
            _ => call.slot.map(GoesTo::Slot),
        }
    }

    /// The address leads to the end of a text, behind its last letter. A name whose front the
    /// code leaves out ends up there when it is too short.
    fn is_end(&self, v: i64) -> bool {
        let before = u32::try_from(v).ok().and_then(|at| at.checked_sub(1));
        before.is_some_and(|at| {
            self.image.is_data(at)
                && matches!(self.image.from(at, 2), [letter, 0] if letter.is_ascii_graphic())
        })
    }

    fn is_code(&self, v: i64) -> bool {
        u32::try_from(v).is_ok_and(|at| self.image.is_code(at))
    }

    /// The text at an address, and what stands before it in the same text.
    pub fn text(&self, v: i64) -> Option<(String, String)> {
        let at = u32::try_from(v).ok().filter(|&at| self.image.is_data(at))?;
        let text = self.image.text(at)?;
        let start = at.checked_sub(LONGEST_FRONT)?;
        let before = self.image.from(start, LONGEST_FRONT as usize);
        let front = before
            .iter()
            .rposition(|b| !(b.is_ascii_graphic() || *b == b' '));
        let front = String::from_utf8_lossy(&before[front.map_or(0, |n| n + 1)..]).into_owned();
        text.one_word().then(|| (text.to_text(), front))
    }

    /// The texts that a function takes up. An address that is never stored nor handed over is
    /// only a base for its neighbours; it is left out when there are others.
    fn take_words(&self, f: &Facts, hashes: &HashMap<u64, String>) -> Vec<Word> {
        let mut words: Vec<(i64, Word)> = f
            .taken
            .iter()
            .filter_map(|&(at, v)| {
                let (text, front) = self.word(v, hashes)?;
                Some((v, Word { at, text, front }))
            })
            .collect();
        if words.len() > 1 {
            let stored = f.stores.iter().map(|s| Some(s.what));
            let handed = f
                .calls
                .iter()
                .flat_map(|c| (0..FOLLOWED).map(|n| f.argument(c, n)));
            let used: HashSet<i64> = stored.chain(handed).filter_map(|p| f.constant(p)).collect();
            let size = self.image.size() as i64;
            let real = |v: &i64| used.contains(v) || !(0..size).contains(v);
            if words.iter().any(|w| real(&w.0)) {
                words.retain(|w| real(&w.0));
            }
        }
        words.into_iter().map(|w| w.1).collect()
    }

    /// Every way to hand over numbers that rise, with the lists handed over so.
    fn ways(&self) -> Vec<(Way, Vec<List>, f64)> {
        let mut all: HashMap<Way, BTreeMap<Pattern, Vec<(Code, Run)>>> = HashMap::new();
        for (code, f) in (0..).zip(self.facts) {
            let words = &self.words[code as usize];
            if words.is_empty() {
                continue;
            }
            let is_number = |v: &i64| (0..FARTHEST).contains(v) && !self.is_address(code, *v);
            let mut runs: BTreeMap<(Way, Pattern), Run> = BTreeMap::new();
            for call in &f.calls {
                let Some(to) = self.target(call) else {
                    continue;
                };
                let arguments: [Option<Place>; FOLLOWED] =
                    std::array::from_fn(|n| f.argument(call, n));
                let pattern: Pattern = std::array::from_fn(|n| match arguments[n] {
                    None => b'-',
                    a if f.constant(a) == Some(0) => b'0',
                    _ => b'x',
                });
                for (n, &a) in arguments.iter().enumerate() {
                    let number = f.constant(a).filter(is_number);
                    if let Some(number) = number {
                        let mut pattern = pattern;
                        if let Some(p) = pattern.get_mut(n) {
                            *p = b'n';
                        }
                        let run = runs.entry(((to, n), pattern)).or_default();
                        run.push((call.at, number));
                    }
                }
            }
            for ((way, pattern), run) in runs {
                let runs = all.entry(way).or_default().entry(pattern).or_default();
                runs.push((code, run));
            }
        }
        let mut ways = Vec::new();
        for (way, patterns) in all {
            let good: Vec<(Pattern, usize, f64)> = patterns
                .iter()
                .filter_map(|(p, runs)| {
                    let lists: Vec<List> = runs
                        .iter()
                        .filter_map(|(code, run)| self.list(*code, run))
                        .collect();
                    let entries = lists.iter().map(|l| l.entries.len()).sum();
                    Some((*p, entries, self.rises(&lists)?))
                })
                .collect();
            let Some(&(_, _, by_one)) = good.iter().max_by_key(|g| g.1) else {
                continue;
            };
            // Patterns that differ only where a value is not known go together.
            let same = |a: &Pattern, b: &Pattern| {
                a.iter()
                    .zip(b)
                    .all(|(a, b)| a == b || *a == b'-' || *b == b'-')
            };
            let mut runs: BTreeMap<Code, Run> = BTreeMap::new();
            for (pattern, more) in &patterns {
                if good.iter().any(|g| same(&g.0, pattern)) {
                    for (code, run) in more {
                        runs.entry(*code).or_default().extend(run);
                    }
                }
            }
            let lists: Vec<List> = runs
                .iter_mut()
                .filter_map(|(&code, run)| {
                    run.sort_unstable();
                    self.list(code, run)
                })
                .collect();
            if lists.len() >= FEWEST_LISTS {
                ways.push((way, lists, by_one));
            }
        }
        ways.sort_by_key(|w| {
            let entries: usize = w.1.iter().map(|l| l.entries.len()).sum();
            (std::cmp::Reverse(entries), w.0)
        });
        ways
    }

    /// The calls of a run that come with words of their own.
    fn list(&self, code: Code, run: &Run) -> Option<List> {
        let words = &self.words[code as usize];
        let mut entries = Vec::new();
        let mut from = 0;
        for &(at, number) in run {
            let to = words.partition_point(|w| w.at < at);
            let words = from..to;
            from = to;
            if !words.is_empty() {
                entries.push(Entry { at, number, words });
            }
        }
        (!entries.is_empty()).then_some(List { code, entries })
    }

    /// Whether the numbers of these lists rise and come with a new word each; then the share
    /// of steps by one.
    fn rises(&self, lists: &[List]) -> Option<f64> {
        let last = |l: &List, e: &Entry| -> String {
            self.words[l.code as usize][e.words.end - 1].text.clone()
        };
        let entries: usize = lists.iter().map(|l| l.entries.len()).sum();
        if entries < 8 {
            return None;
        }
        let (mut up, mut steps, mut by_one, mut lengths) = (0, 0, 0, 0);
        let (mut numbers, mut words) = (HashSet::new(), HashSet::new());
        for list in lists {
            for e in &list.entries {
                let word = last(list, e);
                lengths += usize::from((0..3).contains(&(e.number - word.len() as i64)));
                if list.entries.len() > 1 {
                    numbers.insert(e.number);
                    words.insert(word);
                }
            }
            for pair in list.entries.windows(2) {
                steps += 1;
                up += usize::from(pair[1].number > pair[0].number);
                by_one += usize::from(pair[1].number == pair[0].number + 1);
            }
        }
        let share = |n: usize, of: usize| n as f64 / of.max(1) as f64;
        let good = steps > 0
            && share(up, steps) >= 0.6
            && numbers.len() >= 5
            && words.len() >= 5
            && share(lengths, entries) <= 0.3;
        good.then(|| share(by_one, steps))
    }

    /// The addresses that a value can be, followed through callers and globals.
    fn who(
        &self,
        code: Code,
        place: Option<Place>,
        depth: u32,
        patience: &Cell<u32>,
    ) -> BTreeSet<i64> {
        let mut found = BTreeSet::new();
        let Some((node, offset)) = place.filter(|_| depth <= 5) else {
            return found;
        };
        let f = self.facts(code);
        match f.values[node as usize] {
            Value::Constant(c) => {
                let at = c.wrapping_add(offset);
                if (0x1000..self.image.size() as i64).contains(&at) {
                    found.insert(at);
                }
            }
            Value::Load {
                base,
                offset: o,
                width: 8,
            } if offset == 0 => {
                if let Some(at) = f.constant(Some((base, o))) {
                    found.extend(self.kept(at));
                }
            }
            Value::Argument(n) if offset == 0 => {
                for &caller in self.callers.get(&f.start).into_iter().flatten().take(3000) {
                    let g = self.facts(caller);
                    for call in &g.calls {
                        if self.target(call) != Some(f.start) || patience.get() == 0 {
                            continue;
                        }
                        patience.set(patience.get() - 1);
                        let argument = g.argument(call, usize::from(n));
                        found.extend(self.who(caller, argument, depth + 1, patience));
                    }
                }
            }
            Value::Result(call) => {
                let target = f.calls.get(call as usize).and_then(|c| self.target(c));
                if let Some(to) = target.and_then(|t| self.at(t)) {
                    let g = self.facts(to);
                    for &back in g.returns.iter().flatten() {
                        let value = g.values[back.0 as usize];
                        if matches!(value, Value::Constant(_) | Value::Load { .. }) {
                            found.extend(self.who(to, Some(back), depth + 1, patience));
                        }
                    }
                }
            }
            _ => {}
        }
        found
    }

    /// The one address that a global holds.
    fn kept(&self, global: i64) -> Option<i64> {
        match self.globals.get(&global) {
            Some(held) if held.len() == 1 => held.first().copied(),
            Some(_) => None,
            None => self
                .image
                .pointer(u32::try_from(global).ok()?)
                .map(i64::from),
        }
    }

    /// The argument that stays the same inside a list and differs between lists: the type
    /// that the members belong to. Several, when types with the same members share a function.
    fn owners(&self, way: Way, lists: &[List]) -> (usize, HashMap<Code, BTreeSet<i64>>) {
        let mut best = (0, HashMap::new());
        for n in (0..FOLLOWED).filter(|&n| n != way.1) {
            let mut owners = HashMap::new();
            for list in lists {
                let f = self.facts(list.code);
                let handed = list.entries.iter().filter_map(|e| argument(f, e.at, n));
                let handed: HashSet<Place> = handed.collect();
                if handed.len() == 1 {
                    let patience = Cell::new(PATIENCE);
                    let place = handed.into_iter().next();
                    let mut who = self.who(list.code, place, 0, &patience);
                    // A text, such as the name of a source file, owns no members.
                    who.retain(|&at| self.text(at).is_none() && !self.is_code(at));
                    if !who.is_empty() {
                        owners.insert(list.code, who);
                    }
                }
            }
            let different: HashSet<i64> = owners.values().flatten().copied().collect();
            if different.len() > best.0 {
                best = (different.len(), owners);
            }
        }
        best
    }

    /// Lists whose owner is made on the spot: the same new object in every call. Its name is
    /// the text before the first member's own.
    fn fresh(&self, way: Way, lists: &[List]) -> HashMap<Code, (Place, String)> {
        let mut best = HashMap::new();
        for n in (0..FOLLOWED).filter(|&n| n != way.1) {
            let mut owners = HashMap::new();
            for list in lists {
                let f = self.facts(list.code);
                let handed: HashSet<Option<Place>> =
                    list.entries.iter().map(|e| argument(f, e.at, n)).collect();
                let first = &list.entries[0].words;
                if let (1, Some(&Some(place))) = (handed.len(), handed.iter().next()) {
                    if first.len() > 1 && matches!(f.values[place.0 as usize], Value::Result(_)) {
                        let name = self.words[list.code as usize][first.start].text.clone();
                        owners.insert(list.code, (place, name));
                    }
                }
            }
            if owners.len() > best.len() {
                best = owners;
            }
        }
        best
    }

    /// What nearly every name is cut from, such as a mark for members that the code leaves out.
    /// A name behind it is whole.
    fn usual_front(&self, lists: &[List]) -> String {
        let mut names: BTreeMap<&str, HashSet<&str>> = BTreeMap::new();
        for list in lists {
            let words = &self.words[list.code as usize];
            for e in &list.entries {
                let own = &words[e.words.end - 1];
                names.entry(&own.front).or_default().insert(&own.text);
            }
        }
        let all: usize = names.values().map(HashSet::len).sum();
        let most = names.iter().max_by_key(|n| n.1.len());
        most.filter(|n| n.1.len() >= FEWEST_LISTS && 2 * n.1.len() > all)
            .map_or_else(String::new, |n| (*n.0).to_owned())
    }

    /// Whether texts between two calls say more about the call before them, not about the one
    /// after. The more alike words decide.
    fn looks_back(&self, lists: &[List]) -> bool {
        let like = |a: &str, b: &str| {
            let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
            a.ends_with(&b) || b.ends_with(&a)
        };
        let (mut before, mut after) = (0, 0);
        for list in lists {
            let words = &self.words[list.code as usize];
            for pair in list.entries.windows(2) {
                let (x, y) = (&words[pair[0].words.end - 1], &words[pair[1].words.end - 1]);
                for w in &words[pair[1].words.start..pair[1].words.end - 1] {
                    // The name itself, taken up twice, tells nothing.
                    if w.text == x.text || w.text == y.text {
                        continue;
                    }
                    match (like(&w.text, &x.text), like(&w.text, &y.text)) {
                        (true, false) => before += 1,
                        (false, true) => after += 1,
                        _ => {}
                    }
                }
            }
        }
        before > after
    }

    /// What a value is, whether the small function behind it was written out or not.
    pub fn same(&self, code: Code, place: Option<Place>, depth: u32) -> Option<Same> {
        let (node, _) = place.filter(|p| p.1 == 0 && depth <= 4)?;
        let f = self.facts(code);
        match f.values[node as usize] {
            Value::Load { base, offset, .. } => f.constant(Some((base, offset))).map(Same::Global),
            Value::Result(call) => {
                let to = self.target(f.calls.get(call as usize)?)?;
                Some(self.same_made(self.at(to)?, depth + 1))
            }
            _ => None,
        }
    }

    pub fn same_made(&self, code: Code, depth: u32) -> Same {
        match self.facts(code).returns[..] {
            [Some(one)] => self
                .same(code, Some(one), depth)
                .unwrap_or(Same::Made(code)),
            _ => Same::Made(code),
        }
    }

    /// Finds the call that makes a type known, with its size and maybe its kind; then every
    /// such call in the program is a type. Gives the role of the kind.
    fn read_records(&mut self, last: &HashMap<i64, i64>, kinds: &Paths) -> Option<Option<Role>> {
        let mut sizes: BTreeMap<SizeRole, Vec<(i64, i64, i64)>> = BTreeMap::new();
        let mut links: BTreeMap<Role, HashMap<i64, Same>> = BTreeMap::new();
        for (&record, &farthest) in last {
            for &code in self.mentions.get(&record).into_iter().flatten() {
                let f = self.facts(code);
                for call in &f.calls {
                    let Some(goes_to) = self.goes_to(call) else {
                        continue;
                    };
                    let is_record = |&n: &usize| f.constant(f.argument(call, n)) == Some(record);
                    let Some(place) = (0..FOLLOWED).find(is_record) else {
                        continue;
                    };
                    for n in (0..FOLLOWED).filter(|&n| n != place) {
                        let argument = f.argument(call, n);
                        let size = f.constant(argument).filter(|&v| self.is_size(code, v));
                        if let (Some(size), GoesTo::Function(to)) = (size, goes_to) {
                            let sizes = sizes.entry((to, place, n)).or_default();
                            sizes.push((size, farthest, record));
                        }
                        if let Some(same) = self.same(code, argument, 0) {
                            links
                                .entry((goes_to, place, n))
                                .or_default()
                                .insert(record, same);
                        }
                    }
                }
            }
        }
        let mut best: Option<((usize, f64), SizeRole)> = None;
        for (&role, sizes) in &sizes {
            let larger = sizes.iter().filter(|s| s.0 > s.1).count();
            let records: HashSet<i64> = sizes.iter().map(|s| s.2).collect();
            let different: HashSet<i64> = sizes.iter().map(|s| s.0).collect();
            let few = 10 * records.len() < 3 * last.len() || different.len() < 8;
            if few || (larger as f64) < 0.97 * sizes.len() as f64 {
                continue;
            }
            let near = |s: &(i64, i64, i64)| (s.0 as f64 / (s.1 + 1) as f64).log2();
            let score = (larger, -sizes.iter().map(near).sum::<f64>());
            if best.is_none_or(|b| score > b.0) {
                best = Some((score, role));
            }
        }
        let (_, (to, place, size)) = best?;
        let known: HashSet<Same> = kinds
            .functions
            .iter()
            .map(|&k| self.same_made(k, 0))
            .collect();
        let role = links
            .iter()
            .filter_map(|(role, link)| {
                let different: HashSet<Same> = link.values().copied().collect();
                let hits = different.intersection(&known).count();
                (2 * different.len() > link.len()).then_some((hits, different.len(), *role))
            })
            .max()
            .map(|r| r.2);
        let callers = self.callers.get(&to).cloned().unwrap_or_default();
        let named_by = self.name_argument(to, &callers);
        let mut records = Vec::new();
        for code in callers {
            let f = self.facts(code);
            for call in f.calls.iter().filter(|c| self.target(c) == Some(to)) {
                let number = |n| f.constant(f.argument(call, n));
                let (Some(record), Some(size)) = (number(place), number(size)) else {
                    continue;
                };
                if !self.is_size(code, size) || record <= 0 {
                    continue;
                }
                let handed = named_by.and_then(|n| self.text(number(n)?));
                let name = match handed {
                    Some((text, front)) => Some(Word {
                        at: call.at,
                        text,
                        front,
                    }),
                    None => {
                        let words = &self.words[code as usize];
                        let to = words.partition_point(|w| w.at < call.at);
                        words[..to].last().cloned()
                    }
                };
                let kind = role.and_then(|role| {
                    let call = f.calls.iter().rfind(|c| {
                        self.goes_to(c) == Some(role.0)
                            && f.constant(f.argument(c, role.1)) == Some(record)
                    })?;
                    self.same(code, f.argument(call, role.2), 0)
                });
                let made = Record {
                    name,
                    size,
                    made: code,
                    kind,
                    parent: None,
                };
                records.push((record, made));
            }
        }
        for (at, record) in records {
            self.records.entry(at).or_insert(record);
        }
        Some(role)
    }

    fn is_size(&self, code: Code, v: i64) -> bool {
        (1..LARGEST).contains(&v) && !self.is_address(code, v)
    }

    /// The argument that hands a name of its own to nearly every call of a function.
    fn name_argument(&self, to: u32, callers: &[Code]) -> Option<usize> {
        let mut words: [HashSet<String>; FOLLOWED] = Default::default();
        let mut calls = 0;
        for &code in callers {
            let f = self.facts(code);
            for call in f.calls.iter().filter(|c| self.target(c) == Some(to)) {
                calls += 1;
                for (n, words) in words.iter_mut().enumerate() {
                    let text = f.constant(f.argument(call, n)).and_then(|v| self.text(v));
                    words.extend(text.map(|t| t.0));
                }
            }
        }
        (0..FOLLOWED)
            .max_by_key(|&n| words[n].len())
            .filter(|&n| 10 * words[n].len() >= 9 * calls)
    }

    /// The place in a record where a second record is put: always the same one, and never one
    /// of a larger type.
    fn read_parents(&mut self) {
        let globals: HashMap<i64, i64> = self
            .globals
            .iter()
            .filter(|(_, held)| held.len() == 1)
            .filter_map(|(&global, held)| Some((global, *held.first()?)))
            .filter(|(_, record)| self.records.contains_key(record))
            .collect();
        let mut pairs: BTreeMap<i64, BTreeMap<i64, BTreeSet<i64>>> = BTreeMap::new();
        for (code, f) in (0..).zip(self.facts) {
            let wanted = |v: &Value| {
                matches!(v, Value::Constant(c)
                    if globals.contains_key(c) || self.records.contains_key(c))
            };
            if f.stores.is_empty() || !f.values.iter().any(wanted) {
                continue;
            }
            for store in &f.stores {
                let parent = match f.values[store.what.0 as usize] {
                    Value::Load { base, offset, .. } if store.what.1 == 0 => f
                        .constant(Some((base, offset)))
                        .and_then(|global| globals.get(&global).copied()),
                    Value::Constant(c) => {
                        Some(c + store.what.1).filter(|c| self.records.contains_key(c))
                    }
                    _ => None,
                };
                let Some(parent) = parent else { continue };
                let (children, place) = match f.values[store.to.0 as usize] {
                    Value::Stack(_) => continue,
                    Value::Constant(c) => {
                        let at = c + store.to.1;
                        let inside = |w: &i64| self.records.contains_key(&(at - w));
                        let Some(w) = (0..0x200).step_by(8).find(inside) else {
                            continue;
                        };
                        (BTreeSet::from([at - w]), w)
                    }
                    _ => {
                        let patience = Cell::new(PATIENCE);
                        let to = Some((store.to.0, 0));
                        (self.who(code, to, 0, &patience), store.to.1)
                    }
                };
                for child in children {
                    let known = self.records.contains_key(&child);
                    if known && child != parent && (0..0x400).contains(&place) {
                        let children = pairs.entry(place).or_default();
                        children.entry(child).or_default().insert(parent);
                    }
                }
            }
        }
        let mut best: Option<(usize, Vec<(i64, i64)>)> = None;
        for children in pairs.values() {
            let one: Vec<(i64, i64)> = children
                .iter()
                .filter(|(_, parents)| parents.len() == 1)
                .filter_map(|(&child, parents)| Some((child, *parents.first()?)))
                .collect();
            let fits = |(child, parent): &&(i64, i64)| {
                self.records[parent].size <= self.records[child].size
            };
            let fit = one.iter().filter(fits).count();
            let good = one.len() >= 8 && fit as f64 >= 0.98 * one.len() as f64;
            if good && best.as_ref().is_none_or(|b| fit > b.0) {
                best = Some((fit, one));
            }
        }
        for (child, parent) in best.map(|b| b.1).unwrap_or_default() {
            if let Some(record) = self.records.get_mut(&child) {
                record.parent = Some(parent);
            }
        }
    }
}

/// A number, and what a short one is when it was widened with its sign.
fn both(v: i64) -> [u64; 2] {
    let long = v as u64;
    let short = i32::try_from(v).map_or(long, |s| u64::from(s as u32));
    [long, short]
}

/// Argument `n` of the call at `at`.
pub(super) fn argument(f: &Facts, at: u32, n: usize) -> Option<Place> {
    let call = f.calls.binary_search_by_key(&at, |c| c.at).ok()?;
    f.argument(&f.calls[call], n)
}

/// One way with everything that was found out about it.
struct Found {
    lists: Vec<List>,
    owners: HashMap<Code, BTreeSet<i64>>,
    kinds: Paths,
    back: bool,
    front: String,
    choices: bool,
}

pub(super) fn read(image: &Image, facts: &[Facts], tell: &dyn Fn(String)) -> ProgramTypes {
    let mut out = ProgramTypes::default();
    let mut reader = Reader::new(image, facts);
    let ways = reader.ways();
    let mut found = Vec::new();
    let mut fresh_owners: HashMap<Code, (Place, String)> = HashMap::new();
    let mut role = None;
    for (way, lists, by_one) in ways {
        let (different, owners) = reader.owners(way, &lists);
        let back = reader.looks_back(&lists);
        let front = reader.usual_front(&lists);
        if 2 * owners.len() < lists.len() || 2 * different < lists.len() {
            let fresh = reader.fresh(way, &lists);
            let names: HashSet<&String> = fresh.values().map(|f| &f.1).collect();
            if 2 * fresh.len() < lists.len() || 10 * names.len() < 8 * fresh.len() {
                continue;
            }
            tell(format!("{} lists of values that code builds", lists.len()));
            for list in &lists {
                let words = &reader.words[list.code as usize];
                let named = |e: &Entry| {
                    let number = u32::try_from(e.number).unwrap_or(0);
                    (words[e.words.end - 1].text.clone(), number)
                };
                out.values.push(Values {
                    name: fresh.get(&list.code).map(|f| f.1.clone()),
                    values: list.entries.iter().map(named).collect(),
                    source: Source::Code(reader.facts(list.code).start),
                });
            }
            fresh_owners.extend(fresh);
            continue;
        }
        let kinds = Paths::find(&reader, &lists);
        let choices = by_one >= CHOICES;
        tell(format!(
            "{} lists that code builds, {different} owners, {} functions of kinds",
            lists.len(),
            kinds.functions.len()
        ));
        if !choices {
            let mut last: HashMap<i64, i64> = HashMap::new();
            for list in &lists {
                let farthest = list.entries.iter().map(|e| e.number).max().unwrap_or(0);
                for &owner in owners.get(&list.code).into_iter().flatten() {
                    let known = last.entry(owner).or_default();
                    *known = farthest.max(*known);
                }
            }
            let Some(kind) = reader.read_records(&last, &kinds) else {
                // Without a size to compare with, any number that rises looks like a place.
                tell("  no call tells a size for them".to_owned());
                continue;
            };
            role = kind.or(role);
        }
        found.push(Found {
            lists,
            owners,
            kinds,
            back,
            front,
            choices,
        });
    }
    if found.is_empty() {
        return out;
    }
    reader.read_parents();
    let functions = found.iter().flat_map(|f| &f.kinds.functions).copied();
    let kinds = Kinds::name(&reader, functions.collect(), role, &fresh_owners);
    let mut members: BTreeMap<i64, (Code, Vec<Member>)> = BTreeMap::new();
    for way in &found {
        for list in &way.lists {
            let made = reader.members(list, way, &kinds);
            let Some(owners) = way.owners.get(&list.code) else {
                if !way.choices {
                    out.types.push(ProgramType {
                        name: None,
                        parent: None,
                        parent_record: None,
                        size: None,
                        members: made,
                        record: None,
                        source: Source::Code(reader.facts(list.code).start),
                    });
                }
                continue;
            };
            for &owner in owners {
                if way.choices {
                    let record = reader.records.get(&owner);
                    let value = |m: &Member| (m.name.clone(), m.offset.unwrap_or(0));
                    out.values.push(Values {
                        name: record.and_then(|r| r.name.as_ref()).map(|w| w.text.clone()),
                        values: made.iter().map(value).collect(),
                        source: Source::Code(reader.facts(list.code).start),
                    });
                } else {
                    let of = members.entry(owner).or_insert((list.code, Vec::new()));
                    of.1.extend(made.iter().cloned());
                }
            }
        }
    }
    let name = |record: &Record| record.name.as_ref().map(|w| w.text.clone());
    for (&at, record) in &reader.records {
        let (code, members) = members.remove(&at).unwrap_or((record.made, Vec::new()));
        out.types.push(ProgramType {
            name: name(record),
            parent: record.parent.and_then(|p| name(&reader.records[&p])),
            parent_record: record.parent.and_then(|p| u32::try_from(p).ok()),
            size: u32::try_from(record.size).ok(),
            members,
            record: u32::try_from(at).ok(),
            source: Source::Code(reader.facts(code).start),
        });
    }
    for (at, (code, members)) in members {
        out.types.push(ProgramType {
            name: None,
            parent: None,
            parent_record: None,
            size: None,
            members,
            record: u32::try_from(at).ok(),
            source: Source::Code(reader.facts(code).start),
        });
    }
    for kind in &mut out.types {
        check(kind);
    }
    out
}

impl Reader<'_> {
    fn members(&self, list: &List, way: &Found, kinds: &Kinds) -> Vec<Member> {
        let words = &self.words[list.code as usize];
        let mut before = 0;
        let mut out = Vec::new();
        for (n, e) in list.entries.iter().enumerate() {
            let own = &words[e.words.end - 1];
            let near = if way.back {
                match list.entries.get(n + 1) {
                    Some(next) => next.words.start..next.words.end - 1,
                    // Up to the next text that another call could own.
                    None => e.words.end..words.len().min(e.words.end + 1),
                }
            } else {
                e.words.start..e.words.end - 1
            };
            let more = &words[near];
            // The text of a cut name stands whole beside it.
            let is_cut = |w: &Word| !w.front.is_empty() && w.front != way.front;
            let whole = more
                .iter()
                .rfind(|w| is_cut(own) && !is_cut(w) && w.text.ends_with(&own.text));
            // The call takes up a name that cannot be read. Then the text belongs to another one.
            let taken = &self.facts(list.code).taken;
            let empty = taken
                .iter()
                .any(|&(at, v)| (own.at + 1..e.at).contains(&at) && self.is_end(v));
            let mut others: Vec<String> = Vec::new();
            // The name of the next member can be taken up twice.
            let next = list
                .entries
                .get(n + 1)
                .map(|e| &words[e.words.end - 1].text);
            let next = next.filter(|_| way.back);
            for w in more.iter().chain(whole.map(|_| own)) {
                let new = w.text != whole.unwrap_or(own).text && Some(&w.text) != next;
                if new && !others.contains(&w.text) {
                    others.push(w.text.clone());
                }
            }
            out.push(Member {
                name: whole.unwrap_or(own).text.clone(),
                other_names: others,
                offset: u32::try_from(e.number).ok(),
                bit: None,
                kind: kinds.of(
                    self,
                    list.code,
                    before,
                    e.at,
                    way.kinds.of.get(&(list.code, e.at)),
                ),
                grade: Grade::Sure,
                doubt: (empty || is_cut(own) && whole.is_none()).then_some(Doubt::Name),
                part: false,
                at: e.at,
            });
            before = e.at;
        }
        out
    }
}

/// Marks what does not fit the size of the type or the order of its list.
fn check(kind: &mut ProgramType) {
    let mut seen: HashMap<u32, usize> = HashMap::new();
    for m in &kind.members {
        *seen.entry(m.offset.unwrap_or(0)).or_default() += 1;
    }
    let mut highest = 0;
    for m in &mut kind.members {
        let offset = m.offset.unwrap_or(0);
        let doubt = if kind.size.is_some_and(|size| offset >= size) {
            Some(Doubt::Outside)
        } else if kind.size.is_none() || kind.name.is_none() {
            Some(Doubt::Unconfirmed)
        } else if seen[&offset] > 1 {
            Some(Doubt::Shared)
        } else if offset < highest {
            Some(Doubt::Order)
        } else {
            None
        };
        highest = highest.max(offset);
        m.doubt = doubt.or(m.doubt);
        if m.doubt.is_some() {
            m.grade = Grade::Lead;
        }
    }
}
