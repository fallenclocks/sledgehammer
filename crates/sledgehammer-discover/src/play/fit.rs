//! How well a place in memory goes with the numbers that a screen showed.

use super::log::Change;
use super::Note;
use crate::library::ids::number;
use crate::library::numbers::Shown;
use crate::living::names::ValueType;

/// Milliseconds that a screen may be behind the memory, or ahead of it.
pub(super) const LAG: u32 = 1500;
/// Milliseconds before and after a note in which what it tells happened.
const AROUND: [u32; 2] = [10_000, 15_000];
/// One of so many notes may be wrong: pictures are misread.
const WRONG: usize = 5;
/// Notes that a place has to meet and not only go past, when there are many.
const ENOUGH: usize = 3;
/// What speaks against a place that had a number, for the notes on it that do not fit. The screen
/// is behind when a number begins and ends.
const LATE: f64 = 0.3;
/// Milliseconds by which a screen can be that late. Without the number for longer than that, a
/// place is another one that had it by chance.
const LATER: u32 = 10_000;
/// What speaks against a place that changed, although the screen showed the same all the time.
const STIRRED: f64 = 0.5;
/// What speaks against a place that only went past a number: a little when it was close to it, and
/// more the further it went at once.
const PAST: [f64; 2] = [0.25, 0.25];
/// What speaks against hundredths when the screen never showed any.
const HUNDREDTHS: f64 = 1.0;
/// The most that may speak against a way, for each number, when it is said to be proven.
const PROVEN: f64 = 0.3;
/// What may speak against a place, for each number, when it is said to fit well.
const FITS: f64 = 0.1;
/// So much rarer than the places that are tried has to be a number that is seen again, if it is
/// the only one.
const RARER: f64 = 20.0;
/// The least number that proves something when it is the only one.
const RARE: f64 = 100.0;
/// How much a note that does not fit speaks against a place, as a logarithm.
const AGAINST: f64 = 3.0;

/// Notes on two values are of the same picture when they are this close.
const SAME_PICTURE: u32 = 200;
/// Pictures that show both of two values, before their sum is a value of its own.
const BOTH: usize = 3;
/// Sums of two values that are looked for at most.
const SUMMED: usize = 48;

/// Stands for whatever a screen with places behind the point makes of a whole number: tenths,
/// hundredths.
pub(super) const SCALED: u32 = 0;

/// Everything that eight bytes can be: how a number is kept, by what it is divided, and where it
/// begins.
pub(super) const FORMS: [Form; 19] = {
    use ValueType::{F32, F64, I16, I32, U8};
    [
        Form(F64, 1, 0),
        Form(F32, 1, 0),
        Form(I32, 1, 0),
        Form(I32, SCALED, 0),
        Form(I16, 1, 0),
        Form(U8, 1, 0),
        Form(U8, 1, 1),
        Form(I16, 1, 2),
        Form(U8, 1, 2),
        Form(U8, 1, 3),
        Form(F32, 1, 4),
        Form(I32, 1, 4),
        Form(I32, SCALED, 4),
        Form(I16, 1, 4),
        Form(U8, 1, 4),
        Form(U8, 1, 5),
        Form(I16, 1, 6),
        Form(U8, 1, 6),
        Form(U8, 1, 7),
    ]
};

/// How a number is kept, by what it is divided, and at which of eight bytes it begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Form(pub(super) ValueType, pub(super) u32, pub(super) u8);

impl Form {
    /// Four bytes with a whole number.
    pub(super) const PLAIN: Self = Self(ValueType::I32, 1, 0);

    /// The number that is kept in this way in eight bytes.
    pub(super) fn of(self, eight: u64) -> f64 {
        number((eight >> (u32::from(self.2) * 8)).to_le_bytes(), self.0)
    }

    pub(super) fn size(self) -> u32 {
        u32::from(self.0.size())
    }
}

/// Eight bytes, and everything that they were before.
pub(super) struct Eight<'a> {
    /// The changes of both halves, by address and time.
    pub(super) changes: &'a [Change],
    /// Where the second half begins.
    half: usize,
    /// What they are at the end.
    end: u64,
}

/// One change of a number.
#[derive(Debug, Clone, Copy)]
struct Step {
    before: u32,
    after: u32,
    old: f64,
    new: f64,
}

/// What a number did, by time.
#[derive(Debug, Default)]
pub(super) struct Line {
    steps: Vec<Step>,
    end: f64,
}

impl<'a> Eight<'a> {
    pub(super) fn new(changes: &'a [Change], end: u64) -> Self {
        let half = changes.partition_point(|c| c.at % 8 == 0);
        Self { changes, half, end }
    }

    /// The changes of the bytes that such a number has. For small numbers these are more.
    pub(super) fn own(&self, form: Form) -> &'a [Change] {
        match (form.size(), form.2) {
            (8, _) => self.changes,
            (_, 0..=3) => &self.changes[..self.half],
            _ => &self.changes[self.half..],
        }
    }

    /// What a number of this form did.
    pub(super) fn line(&self, form: Form, out: &mut Line) {
        out.steps.clear();
        out.end = form.of(self.end);
        let mut push = |c: &Change, old: f64, new: f64| {
            // A change of the other bytes is none.
            if old != new || form.size() >= 4 {
                out.steps.push(Step {
                    before: c.before,
                    after: c.after,
                    old,
                    new,
                });
            }
        };
        if form.size() < 8 {
            let to = if form.2 < 4 { 0 } else { 32 };
            for c in self.own(form) {
                push(
                    c,
                    form.of(u64::from(c.old) << to),
                    form.of(u64::from(c.new) << to),
                );
            }
            return;
        }
        let (low, high) = self.changes.split_at(self.half);
        let first = |half: &[Change], end: u64| half.first().map_or(end as u32, |c| c.old);
        let mut now = [first(low, self.end), first(high, self.end >> 32)];
        let whole = |now: [u32; 2]| form.of(u64::from(now[1]) << 32 | u64::from(now[0]));
        let mut rest = [low, high];
        while let Some(c) = (rest.iter().filter_map(|r| r.first())).min_by_key(|c| c.after) {
            let was = whole(now);
            for (half, now) in rest.iter_mut().zip(&mut now) {
                if let Some((next, more)) = half.split_first().filter(|h| h.0.after == c.after) {
                    *now = next.new;
                    *half = more;
                }
            }
            push(c, was, whole(now));
        }
    }
}

impl Line {
    /// What it was before `from`, and everything that it can have been until `to`.
    fn between(&self, from: u32, to: u32) -> impl Iterator<Item = f64> + Clone + '_ {
        let past = self.steps.partition_point(|s| s.after < from);
        let first = match (past.checked_sub(1), self.steps.first()) {
            (Some(last), _) => self.steps[last].new,
            (None, Some(first)) => first.old,
            (None, None) => self.end,
        };
        let inside = self.steps[past..]
            .iter()
            .take_while(move |s| s.before <= to);
        std::iter::once(first).chain(inside.flat_map(|s| [s.old, s.new]))
    }

    /// What it was at a time, unless it just changed.
    pub(super) fn at(&self, t: u32) -> Option<f64> {
        let near = |s: &Step| s.before <= t + LAG && s.after + LAG >= t;
        if self.steps.iter().any(near) {
            return None;
        }
        self.between(t, t).next()
    }

    /// Whether it changed without anybody noticing in this time. A number that changes in every
    /// look is not written down until it is quiet again.
    fn unknown(&self, from: u32, to: u32) -> bool {
        let after = self.steps.partition_point(|s| s.before <= to);
        let last = after.checked_sub(1).map(|i| &self.steps[i]);
        let Some(last) = last.filter(|l| l.after <= to) else {
            return false;
        };
        // From the last change before the end of this time to the next one.
        let next = self.steps.get(after).map_or(self.end, |s| s.old);
        let mut inside = self.steps[..after].windows(2);
        next != last.new || inside.any(|two| two[1].before >= from && two[0].new != two[1].old)
    }

    pub(super) fn is_still(&self) -> bool {
        self.steps.is_empty()
    }

    pub(super) fn changes(&self) -> usize {
        self.steps.len()
    }

    /// Each change: between which times, and from what to what.
    pub(super) fn steps(&self) -> impl Iterator<Item = (u32, u32, f64, f64)> + '_ {
        self.steps.iter().map(|s| (s.before, s.after, s.old, s.new))
    }

    pub(super) fn end(&self) -> f64 {
        self.end
    }

    /// Everything that it ever was.
    fn all(&self) -> impl Iterator<Item = f64> + '_ {
        let first = self.steps.first().map_or(self.end, |s| s.old);
        std::iter::once(first).chain(self.steps.iter().map(|s| s.new))
    }
}

/// How well a place goes with a note.
#[derive(Clone, Copy, PartialEq)]
enum Fit {
    /// It had what was shown.
    Exact,
    /// It went past it between two looks, or nobody knows what it was then. With how far it went,
    /// from 0 to 1.
    Passed(f64),
    No,
}

/// All that a note says about a value.
#[derive(Debug, Clone)]
struct Told {
    t_ms: u32,
    from: u32,
    to: u32,
    says: Says,
}

#[derive(Debug, Clone, PartialEq)]
enum Says {
    /// It is between these two, or between the second two. The number itself comes last.
    Between([(f64, f64); 2], f64),
    By(f64),
}

/// A screen rounds, and some games round up so that nobody has 0 health and lives. So a number
/// stands for everything that is less than one away, in its last place.
fn around(n: f64, places: usize) -> Says {
    let one = 0.1_f64.powi(places as i32);
    let both = (n - one * 0.9999, n + one * 0.9999);
    Says::Between([both, both], n)
}

/// When it happened.
pub(super) fn window(note: &Note) -> (u32, u32) {
    match note.until_ms {
        Some(until) => (note.t_ms, until),
        None => (
            note.t_ms.saturating_sub(AROUND[0]),
            note.t_ms.saturating_add(AROUND[1]),
        ),
    }
}

impl Told {
    fn new(note: &Note, says: Says) -> Self {
        let (from, to) = match says {
            Says::Between(..) => {
                let to = note.until_ms.unwrap_or(note.t_ms);
                (note.t_ms.saturating_sub(LAG), to + LAG)
            }
            Says::By(_) => window(note),
        };
        Self {
            t_ms: note.t_ms,
            from,
            to,
            says,
        }
    }

    fn number(&self) -> Option<f64> {
        match self.says {
            Says::Between(_, n) => Some(n),
            Says::By(_) => None,
        }
    }

    /// Whether a place had the number a little earlier or later.
    fn is_late(&self, line: &Line, divide: f64) -> bool {
        let Says::Between(ranges, _) = &self.says else {
            return true;
        };
        let mut all = line.between(self.from.saturating_sub(LATER), self.to + LATER);
        all.any(|v| ranges.iter().any(|r| r.0 < v / divide && v / divide < r.1))
    }

    fn fits(&self, line: &Line, form: Form, divide: f64, span: f64) -> Fit {
        match &self.says {
            Says::Between(ranges, n) => {
                let all = line.between(self.from, self.to);
                let good = |v: f64| {
                    let v = v / divide;
                    ranges.iter().any(|r| r.0 < v && v < r.1)
                };
                if all.clone().any(good) {
                    return Fit::Exact;
                }
                if line.steps.is_empty() {
                    return Fit::No;
                }
                let below = all.clone().any(|v| v / divide < *n);
                let above = all.clone().any(|v| v / divide > *n);
                if line.unknown(self.from, self.to) {
                    Fit::Passed(1.0)
                } else if below && above {
                    let far = all.map(|v| (v / divide - n).abs() / span);
                    Fit::Passed(far.fold(0.0, f64::max).min(1.0))
                } else {
                    Fit::No
                }
            }
            Says::By(by) => {
                let by = by * divide;
                let near: f64 = match form.0 {
                    ValueType::F32 | ValueType::F64 => 0.51,
                    _ => 0.01,
                };
                let good = line.between(self.from, self.from).any(|b| {
                    let good = |a: f64| a != b && (a - b - by).abs() <= near.min(by.abs() / 4.0);
                    line.between(self.to, self.to).any(good)
                });
                if good {
                    Fit::Exact
                } else {
                    Fit::No
                }
            }
        }
    }
}

/// How well a place goes with all notes on a value.
#[derive(Debug, Clone, Default)]
pub(super) struct Score {
    /// Which notes it does not fit.
    pub(super) wrong: Vec<u32>,
    /// Which notes it only went past.
    pub(super) passed: Vec<u32>,
    /// What speaks against it. Nothing for a place that had each number when it was shown.
    pub(super) against: f64,
    /// What speaks for it: how rare it is that a place fits at all, and that others from the same
    /// screen fit right beside it. A logarithm.
    pub(super) with: f64,
}

impl Score {
    /// How much speaks for a place in all.
    pub(super) fn total(&self) -> f64 {
        self.with - AGAINST * self.against
    }
}

/// What a number is, besides one that somebody noted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sort {
    /// It has notes of its own.
    Own,
    /// It is what two others are together, or what one is without the other.
    Of(usize, usize),
    /// The hour of a clock, or its minute, or all of it in one number.
    Hour(usize),
    Minute(usize),
    Whole(usize),
}

/// All notes on one value, by time.
#[derive(Debug, Clone)]
pub(super) struct Asked {
    pub(super) id: String,
    pub(super) sort: Sort,
    told: Vec<Told>,
    /// Where each run of notes with the same number begins and ends. Ten pictures of the same
    /// number say hardly more than one.
    runs: Vec<(usize, usize)>,
    /// All numbers that a place can have had, by size. None when it only told by how much it
    /// changed.
    may: Option<Vec<(f64, f64)>>,
    /// The number that nearly all runs are about. Only then something that never changed can
    /// be it.
    pub(super) steady: Option<f64>,
    /// From the smallest number that was shown to the largest.
    span: f64,
    /// Whether the screen showed places behind the point.
    cents: bool,
    /// By what a whole number is divided for them.
    tens: u32,
    /// How many of what it counts are one on the screen, such as 60 minutes for an hour.
    one: u32,
}

impl Asked {
    fn of(id: String, sort: Sort, mut told: Vec<Told>, places: usize) -> Self {
        told.sort_by_key(|t| t.t_ms);
        let shown = told.iter().filter_map(Told::number);
        let (low, high) = shown.fold((f64::MAX, f64::MIN), |(l, h), n| (l.min(n), h.max(n)));
        let span = if high > low {
            high - low
        } else {
            high.abs().max(1.0)
        };
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for i in 0..told.len() {
            let same = i > 0 && told[i].number().is_some() && told[i - 1].says == told[i].says;
            match runs.last_mut() {
                Some(run) if same => run.1 = i + 1,
                _ => runs.push((i, i + 1)),
            }
        }
        let mut numbers: Vec<f64> = (runs.iter()).filter_map(|r| told[r.0].number()).collect();
        numbers.sort_by(f64::total_cmp);
        let most = numbers
            .chunk_by(|a, b| a == b)
            .max_by_key(|same| same.len());
        let steady = most.filter(|same| runs.len() - same.len() <= runs.len() / WRONG);
        let steady = steady.map(|same| same[0]);
        let mut may = Some(Vec::new());
        for told in &told {
            match (&told.says, &mut may) {
                (Says::Between(ranges, _), Some(may)) => may.extend(ranges),
                _ => may = None,
            }
        }
        if let Some(may) = &mut may {
            may.sort_by(|a: &(f64, f64), b| a.0.total_cmp(&b.0));
            may.dedup_by(|b, a| {
                let one = b.0 <= a.1;
                a.1 = if one { a.1.max(b.1) } else { a.1 };
                one
            });
        }
        Self {
            id,
            sort,
            told,
            runs,
            may,
            steady,
            span,
            cents: places > 0,
            tens: if places == 0 {
                100
            } else {
                10_u32.pow(places as u32)
            },
            one: 1,
        }
    }

    /// Everything that the notes ask for: the values themselves, and the parts of a clock.
    pub(super) fn all<'n>(values: impl Iterator<Item = (&'n str, &'n [&'n Note])>) -> Vec<Self> {
        let mut out: Vec<Self> = Vec::new();
        let mut clocks: Vec<(usize, Vec<(&Note, u32)>)> = Vec::new();
        for (id, notes) in values {
            let mut times: Vec<(&Note, u32)> = Vec::new();
            let mut told = Vec::new();
            let mut behind = 0;
            for note in notes {
                match (&note.shows, note.by) {
                    (Some(text), _) => match Shown::parse(text) {
                        Some(Shown::Time(minutes)) => times.push((note, minutes)),
                        Some(Shown::Number(n) | Shown::Cents(n)) => {
                            let places = text.split_once('.').map_or(0, |(_, p)| p.len().min(4));
                            behind = behind.max(places);
                            told.push(Told::new(note, around(n, places)));
                        }
                        None => {}
                    },
                    (None, Some(by)) => told.push(Told::new(note, Says::By(by))),
                    _ => {}
                }
            }
            if !times.is_empty() {
                clocks.push((out.len(), times));
            }
            out.push(Self::of(id.into(), Sort::Own, told, behind));
        }
        for (i, times) in clocks {
            out.extend(clock(i, &out[i].id, &times));
        }
        out
    }

    /// What two values of the same screen are together, for those that are not there themselves.
    /// Also gives the values that they are made of.
    pub(super) fn sums(asked: &[Self], there: &[bool]) -> (Vec<usize>, Vec<Self>) {
        let own = (0..asked.len()).filter(|i| asked[*i].sort == Sort::Own);
        let own: Vec<usize> = own.filter(|i| asked[*i].steady.is_none()).collect();
        let (mut of, mut out) = (Vec::new(), Vec::new());
        for (i, &a) in own.iter().enumerate() {
            for &b in &own[i + 1..] {
                let same = screen(&asked[a].id) == screen(&asked[b].id);
                if !same || (there[a] && there[b]) || out.len() >= SUMMED {
                    continue;
                }
                let sums = asked[a].and(&asked[b], a, b);
                if !sums.is_empty() {
                    of.extend([a, b]);
                    out.extend(sums);
                }
            }
        }
        of.sort_unstable();
        of.dedup();
        (of, out)
    }

    /// What this and another value are together, when enough pictures show both.
    fn and(&self, other: &Self, a: usize, b: usize) -> Vec<Self> {
        let both: Vec<(&Told, f64, f64)> = (self.told.iter())
            .filter_map(|t| {
                let near = other.told.iter().min_by_key(|o| o.t_ms.abs_diff(t.t_ms))?;
                let same = near.t_ms.abs_diff(t.t_ms) <= SAME_PICTURE;
                same.then_some((t, t.number()?, near.number()?))
            })
            .collect();
        let differ =
            |of: &dyn Fn(&(&Told, f64, f64)) -> f64| both.iter().any(|x| of(x) != of(&both[0]));
        if both.len() < BOTH || self.cents || other.cents || !differ(&|x| x.1) || !differ(&|x| x.2)
        {
            return Vec::new();
        }
        type Sum = fn(f64, f64) -> f64;
        let sums: [(&str, Sum); 3] = [
            ("+", |x, y| x + y),
            ("-", |x, y| x - y),
            ("less than", |x, y| y - x),
        ];
        let mut out = Vec::new();
        for (word, sum) in sums {
            let told = both.iter().map(|(t, x, y)| Told {
                says: around(sum(*x, *y), 0),
                ..(*t).clone()
            });
            let told: Vec<Told> = told.collect();
            // What is left of something is no negative number.
            if told.iter().any(|t| t.number().is_some_and(|n| n < 0.0)) {
                continue;
            }
            let id = match word {
                "less than" => format!("{} - {}", other.id, self.id),
                _ => format!("{} {word} {}", self.id, other.id),
            };
            out.push(Self::of(id, Sort::Of(a, b), told, 0));
        }
        out
    }

    /// The numbers that it stands for, when no screen shows them.
    pub(super) fn shown(&self, notes: &[&Note]) -> Vec<String> {
        let numbers = self.told.iter().filter_map(Told::number);
        let numbers = numbers.filter(|_| notes.is_empty());
        numbers.map(|n| n.to_string()).collect()
    }

    /// How many notes there are.
    pub(super) fn notes(&self) -> usize {
        self.told.len()
    }

    /// Whether a place can have had one of the numbers at all. Most did not, and this is quick.
    pub(super) fn can(&self, line: &Line, form: Form) -> bool {
        let divide = self.scale(form);
        self.may.is_none() || line.all().any(|v| self.may_be(v / divide))
    }

    /// Whether this can be one of the numbers.
    pub(super) fn may_be(&self, v: f64) -> bool {
        self.may.as_ref().is_none_or(|may| {
            let past = may.partition_point(|r| r.0 < v);
            past > 0 && v < may[past - 1].1
        })
    }

    /// By what such a number is divided for the screen.
    pub(super) const fn divide(&self, form: Form) -> u32 {
        let scale = if form.1 == SCALED { self.tens } else { form.1 };
        scale * self.one
    }

    /// The same, for the numbers of the notes.
    fn scale(&self, form: Form) -> f64 {
        f64::from(self.divide(form) / self.one)
    }

    /// Whether all notes on this say the same as those on another.
    pub(super) fn is_same(&self, other: &Self) -> bool {
        let numbers = |a: &Self| {
            let numbers = a.runs.iter().map(|r| a.told[r.0].number());
            numbers.collect::<Vec<_>>()
        };
        numbers(self) == numbers(other)
    }

    /// Whether another number beside this one says something: it is on the same screen, and is
    /// not only another way to look at the same number.
    pub(super) fn is_beside(&self, own: usize, other: &Self, i: usize) -> bool {
        let parts = |s: Sort| matches!(s, Sort::Hour(_) | Sort::Minute(_));
        let clock = |s: Sort| match s {
            Sort::Hour(of) | Sort::Minute(of) | Sort::Whole(of) => Some(of),
            _ => None,
        };
        let same = clock(self.sort).is_some() && clock(self.sort) == clock(other.sort);
        own != i && (!same || (parts(self.sort) && parts(other.sort)))
    }

    /// Whether the screen only ever showed 0. Nearly all of the memory is that.
    pub(super) fn is_nothing(&self) -> bool {
        self.steady == Some(0.0) && self.told.iter().all(|t| t.number() == Some(0.0))
    }

    /// Whether numbers of this form are looked for at all.
    pub(super) fn takes(&self, form: Form) -> bool {
        match self.sort {
            _ if self.is_nothing() => false,
            Sort::Whole(_) => form.1 == 1 && form.size() >= 4,
            Sort::Hour(_) | Sort::Minute(_) | Sort::Of(..) => form.1 == 1,
            Sort::Own => true,
        }
    }

    /// How well a place fits. None when too much speaks against it.
    pub(super) fn judge(&self, line: &Line, form: Form) -> Option<Score> {
        if self.told.is_empty() {
            return None;
        }
        let mut out = Score::default();
        let divide = self.scale(form);
        if form.1 == SCALED && !self.cents {
            out.against = HUNDREDTHS;
        }
        if self.runs.len() == 1 && self.told.len() > 1 && !line.is_still() {
            out.against += STIRRED;
        }
        let (mut met, mut missed) = (0, 0);
        for run in &self.runs {
            let (mut exact, mut wrong, mut late, mut past) = (0, 0, 0, 0.0);
            let told = &self.told[run.0..run.1];
            for one in told {
                match one.fits(line, form, divide, self.span) {
                    Fit::Exact => exact += 1,
                    Fit::Passed(far) => {
                        out.passed.push(one.t_ms);
                        past += PAST[0] + PAST[1] * far;
                    }
                    Fit::No => {
                        wrong += 1;
                        late += u32::from(one.is_late(line, divide));
                        out.wrong.push(one.t_ms);
                    }
                }
            }
            met += exact;
            let all = told.len() as f64;
            out.against += if exact > 0 {
                LATE * (f64::from(late) + past) / all + f64::from(wrong - late)
            } else {
                (f64::from(wrong) + past) / all
            };
            missed += usize::from(exact == 0 && wrong > 0);
            if missed > self.runs.len() / WRONG {
                return None;
            }
        }
        // To go past a number is easy, so some have to be met.
        let enough = met >= ENOUGH || met * 2 >= self.told.len();
        (enough && out.wrong.len() * 2 <= self.told.len()).then_some(out)
    }

    /// Whether so little speaks against a way that it can be the right one. It is not picked from
    /// millions of places, so it has to fit better than the best of those.
    pub(super) fn is_good(&self, score: &Score) -> bool {
        score.against <= PROVEN * self.runs.len() as f64
    }

    /// How much the numbers beside a place count, and the place for those: all when it fits well,
    /// nothing when it is as bad as a way that is no good. What a screen is drawn from has all of
    /// its numbers beside each other for a moment, and does not fit for long.
    pub(super) fn trust(&self, score: &Score) -> f64 {
        let bad = score.against / self.runs.len().max(1) as f64;
        ((PROVEN - bad) / (PROVEN - FITS)).clamp(0.0, 1.0)
    }

    /// Whether a place that fits proves something, when so many were tried: it had two different
    /// numbers, or one that is much rarer than that.
    pub(super) fn proves(&self, tried: usize, score: &Score, divide: u32) -> bool {
        // To go past a number proves nothing.
        let bad = |t: u32| score.wrong.contains(&t) || score.passed.contains(&t);
        let good = self.told.iter().filter(|t| !bad(t.t_ms));
        let mut numbers: Vec<f64> = good.clone().filter_map(Told::number).collect();
        numbers.sort_by(f64::total_cmp);
        numbers.dedup();
        let steps = good.filter(|t| t.number().is_none()).count();
        let rare = |n: &f64| n.abs() * f64::from(divide) >= RARE.max(RARER * tried as f64);
        numbers.len() + steps >= 2 || numbers.first().is_some_and(rare)
    }
}

/// The part of an ID that values of the same screen share.
fn screen(id: &str) -> &str {
    id.rsplit_once('.').map_or("", |(screen, _)| screen)
}

/// The parts of a clock, and the ways to keep all of it as one number.
fn clock(of: usize, id: &str, times: &[(&Note, u32)]) -> Vec<Asked> {
    let half_day = 12.0;
    // A screen that shows 12 hours can mean two times.
    let both = |low: f64, high: f64, other: f64, n: f64| {
        Says::Between([(low, high), (low + other, high + other)], n)
    };
    let told = |says: &dyn Fn(f64, f64) -> Says| -> Vec<Told> {
        let one = |(note, minutes): &(&Note, u32)| {
            let (hour, minute) = (minutes / 60, minutes % 60);
            Told::new(note, says(f64::from(hour), f64::from(minute)))
        };
        times.iter().map(one).collect()
    };
    let twice = |hour: f64| if hour < half_day { half_day } else { -half_day };
    let hour = told(&|h, _| {
        let other = if h == half_day { -h } else { twice(h) };
        both(h - 0.5, h + 0.5, other, h)
    });
    let minute = told(&|_, m| both(m - 0.5, m + 0.5, 0.0, m));
    let mut out = vec![
        Asked::of(format!("{id} (hour)"), Sort::Hour(of), hour, 0),
        Asked::of(format!("{id} (minute)"), Sort::Minute(of), minute, 0),
    ];
    for (name, an_hour) in [("hours", 1), ("minutes", 60), ("seconds", 3600)] {
        let one = f64::from(an_hour);
        let all = told(&|h, m| {
            let at = (h + m / 60.0) * one;
            both(at - one / 6e4, at + one / 60.0, twice(h) * one, at)
        });
        let id = format!("{id} (in {name})");
        out.push(Asked {
            one: an_hour,
            ..Asked::of(id, Sort::Whole(of), all, 0)
        });
    }
    out
}
