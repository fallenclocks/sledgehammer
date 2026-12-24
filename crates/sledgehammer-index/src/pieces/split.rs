//! Where one source file ends and the next begins.
//!
//! Every pair of functions that stand near each other gets a number: above zero when
//! something says that they are from one file, below zero when something says that they are
//! not. The best split is the one whose pieces have the highest sum. It is found exactly,
//! by going through the functions once.
//!
//! There is no learned table. How much an order tells is measured in the program itself,
//! from neighbours (nearly always one file) and from functions far apart (nearly always
//! two). The seven weights below were set on eleven programs.

/// One place per function in one of the linker's orders: `(function, address)`, by function.
pub(super) type Order = Vec<(u32, u32)>;

/// Something that ties two functions together, `low < high`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Link {
    pub low: u32,
    pub high: u32,
    pub weight: f32,
}

/// What the split is worked out from.
#[derive(Debug, Default)]
pub(super) struct Evidence {
    /// Number of functions.
    pub functions: usize,
    /// Of unwind records, read-only data, data and empty data, in this order.
    pub orders: Vec<Order>,
    /// Sorted by `high`.
    pub links: Vec<Link>,
}

impl Evidence {
    /// Whether the functions stand where the linker put them, file by file. Ties must reach
    /// near functions much more often than chance. When each file was `compiled_alone`, the
    /// unwind records also stand in the order of files and in no order inside a file.
    #[allow(clippy::cast_precision_loss)]
    pub fn follows_files(&self, compiled_alone: bool) -> bool {
        let near = |l: &&Link| l.high - l.low <= NEAR;
        let share = self.links.iter().filter(near).count() as f64 / self.links.len().max(1) as f64;
        let chance = f64::from(2 * NEAR) / self.functions as f64;
        let unwind = self.orders.first().and_then(|o| rates(o));
        share > chance + 0.25
            && (!compiled_alone
                || unwind.is_some_and(|(same, apart)| same > 0.25 && apart < same / 2.0))
    }
}

/// Places compared with each place of an order, and functions pulled apart, each way.
const REACH: usize = 40;
/// Weight of the orders. A pair counts less the further apart its places are, so that the
/// sum over a border grows with the number of places, as the chance of a clean border falls.
const ORDER_WEIGHT: f64 = 6.0;
/// No single pair counts for more than this, before [`ORDER_WEIGHT`].
const MOST: f64 = 6.0;
/// Two orders are never taken for better than this share of wrong pairs between files.
const LEAST_APART: f64 = 0.005;
/// Fewer places than this say nothing.
const LEAST_PLACES: usize = 40;
/// What a cut costs.
const CUT_COST: f64 = 2.0;
/// How hard neighbours are pulled apart, so that nothing holds together without a reason.
pub(super) const PULL: f64 = 0.3;
/// The same for the parts of a piece that surely belong together.
pub(super) const STRICT_PULL: f64 = 2.0;
/// Ties reach no further than this many functions.
const FAR: usize = 400;
/// Ties between functions this close count as near.
const NEAR: u32 = 100;
/// Longest piece, in functions.
const LONGEST: usize = 2500;

/// An order with what a pair of its places tells.
struct Weighed<'a> {
    places: &'a [(u32, u32)],
    /// For a pair that stands the other way round.
    turned: f64,
    /// For a pair in the right order.
    straight: f64,
}

/// The share of neighbouring places that stand the other way round, nearly all of them from
/// one file, and the same for places far apart, nearly all of them from two.
fn rates(places: &[(u32, u32)]) -> Option<(f64, f64)> {
    if places.len() < LEAST_PLACES {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let turned = |distance: usize| {
        let pairs = places.len() - distance;
        let n = (0..pairs)
            .filter(|&i| places[i + distance].1 < places[i].1)
            .count();
        (n as f64 + 1.0) / (pairs as f64 + 2.0)
    };
    let same = turned(1);
    let apart = [60, 130, 300]
        .into_iter()
        .filter(|d| places.len() > d + 40)
        .map(&turned)
        .reduce(f64::min)
        .unwrap_or_else(|| turned(REACH.min(places.len() - 1)))
        .max(LEAST_APART);
    Some((same, apart))
}

/// Measures the order in this program. `None` when it tells nothing about files.
fn weigh(places: &[(u32, u32)]) -> Option<Weighed<'_>> {
    let (same, apart) = rates(places)?;
    (apart < same * 0.95).then(|| Weighed {
        places,
        turned: (same / apart).ln().min(MOST) * ORDER_WEIGHT,
        straight: ((1.0 - same) / (1.0 - apart)).ln() * ORDER_WEIGHT,
    })
}

/// Hands out every pair with its number, by the later function.
struct Pairs<'a> {
    orders: Vec<(Weighed<'a>, usize)>,
    links: std::iter::Peekable<std::slice::Iter<'a, Link>>,
    pull: f64,
}

impl<'a> Pairs<'a> {
    fn new(evidence: &'a Evidence, pull: f64) -> Self {
        Self {
            orders: evidence
                .orders
                .iter()
                .filter_map(|o| weigh(o))
                .map(|w| (w, 0))
                .collect(),
            links: evidence.links.iter().peekable(),
            pull,
        }
    }

    /// Every pair whose later function is `high`. Call it with 0, 1, 2 and so on.
    #[allow(clippy::cast_precision_loss)]
    fn of(&mut self, high: usize, mut f: impl FnMut(usize, f64)) {
        for (order, next) in &mut self.orders {
            let at = *next;
            let Some(&(function, place)) = order.places.get(at) else {
                continue;
            };
            if function as usize != high {
                continue;
            }
            *next += 1;
            for distance in 1..=REACH.min(at) {
                let (low, before) = order.places[at - distance];
                let weight = if place < before {
                    order.turned
                } else {
                    order.straight
                };
                f(low as usize, weight / distance as f64);
            }
        }
        while let Some(link) = self.links.next_if(|l| l.high as usize == high) {
            if high - (link.low as usize) < FAR {
                f(link.low as usize, f64::from(link.weight));
            }
        }
        for distance in 1..=REACH.min(high) {
            f(high - distance, -self.pull / distance as f64);
        }
    }
}

/// The first function of every piece, in order.
pub(super) fn best(evidence: &Evidence, pull: f64) -> Vec<usize> {
    let n = evidence.functions;
    let mut pairs = Pairs::new(evidence, pull);
    // Best sum of everything before a function, and the piece that ends there.
    let mut best = vec![0.0f64; n + 1];
    let mut first = vec![0usize; n + 1];
    // Sum of a piece from each start up to the current function.
    let mut sums = vec![0.0f64; n];
    let mut added = vec![0.0f64; n];
    for last in 0..n {
        let low = (last + 1).saturating_sub(LONGEST);
        pairs.of(last, |other, weight| {
            if other >= low {
                added[other] += weight;
            }
        });
        let (mut run, mut top) = (0.0, (f64::NEG_INFINITY, last));
        for start in (low..=last).rev() {
            run += std::mem::take(&mut added[start]);
            sums[start] += run;
            let value = best[start] + sums[start];
            if value > top.0 {
                top = (value, start);
            }
        }
        best[last + 1] = top.0 - CUT_COST;
        first[last + 1] = top.1;
    }
    let mut starts = Vec::new();
    let mut end = n;
    while end > 0 {
        end = first[end];
        starts.push(end);
    }
    starts.reverse();
    starts
}

/// For every piece but the first: how strongly the evidence keeps it apart from the one
/// before.
pub(super) fn strengths(evidence: &Evidence, starts: &[usize]) -> Vec<f64> {
    let mut out = vec![0.0; starts.len()];
    let mut pairs = Pairs::new(evidence, PULL);
    let mut piece = 0;
    for high in 0..evidence.functions {
        while starts.get(piece + 1).is_some_and(|&s| s <= high) {
            piece += 1;
        }
        if piece == 0 {
            pairs.of(high, |_, _| {});
            continue;
        }
        let before = starts[piece - 1]..starts[piece];
        pairs.of(high, |low, weight| {
            if before.contains(&low) {
                out[piece] -= weight;
            }
        });
    }
    out
}
