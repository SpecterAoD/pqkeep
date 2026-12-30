//! Compares the run time of two classes of inputs (Welch's t-test, as in dudect). The laptop or server is shared:
//! classes alternate at random, slow samples are cropped, and only a difference that comes back counts.

use std::fmt;

/// Usual limit for |t|.
const LIMIT: f64 = 4.5;
const RUNS: usize = 5;
/// Share of the fastest samples that is looked at, in percent.
const CROPS: [usize; 4] = [50, 75, 90, 100];

/// Samples that are compared with their common median.
const BLOCK: usize = 100;

/// Runs the operation once on an input of the class and returns the nanoseconds.
pub type Sampler = dyn FnMut(bool) -> i64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Reported,
    NotReported,
    Inconclusive,
}

pub struct Measurement {
    pub outcome: Outcome,
    /// Largest t of each run.
    largest: Vec<f64>,
    /// Difference that would have reached the limit in the fastest 90 percent of the last run, and the usual time.
    visible: f64,
    usual: f64,
}

impl fmt::Display for Measurement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.outcome {
            Outcome::Reported => "reported",
            Outcome::NotReported => "not reported under these conditions",
            Outcome::Inconclusive => "inconclusive",
        })?;
        write!(f, " (t")?;
        self.largest
            .iter()
            .try_for_each(|t| write!(f, " {t:+.1}"))?;
        write!(
            f,
            "; usually {:.0} ns, visible from {:.1} ns)",
            self.usual, self.visible
        )
    }
}

fn mean_and_variance(values: &[f64]) -> (f64, f64) {
    let count = values.len() as f64;
    let mean = values.iter().sum::<f64>() / count;
    let squares: f64 = values.iter().map(|v| (v - mean).powi(2)).sum();
    (mean, squares / (count - 1.0))
}

/// t and the standard error of the difference.
fn welch(a: &[f64], b: &[f64]) -> (f64, f64) {
    let ((mean_a, var_a), (mean_b, var_b)) = (mean_and_variance(a), mean_and_variance(b));
    let error = (var_a / a.len() as f64 + var_b / b.len() as f64).sqrt();
    assert!(error > 0.0, "the clock is too coarse");
    ((mean_a - mean_b) / error, error)
}

/// The classes among the fastest `percent` of the sorted samples. Equal times stay together: cutting between them would
/// prefer the class that sorts first.
fn crop(sorted: &[(i64, bool)], percent: usize) -> [Vec<f64>; 2] {
    let slowest = sorted[sorted.len() * percent / 100 - 1].0;
    let kept = &sorted[..sorted.partition_point(|sample| sample.0 <= slowest)];
    [false, true].map(|class| {
        let of_class = kept.iter().filter(|sample| sample.1 == class);
        of_class.map(|sample| sample.0 as f64).collect()
    })
}

/// Subtracts from each sample the median of its block and returns the mean of these medians. Without this, a change of the
/// CPU's speed during the run would let the crop keep only the faster class of the slow part and turn the sign.
fn level(taken: &mut [(i64, bool)]) -> f64 {
    let mut medians = Vec::new();
    for block in taken.chunks_mut(BLOCK) {
        let mut times: Vec<_> = block.iter().map(|sample| sample.0).collect();
        let median = *times.select_nth_unstable(block.len() / 2).1;
        block.iter_mut().for_each(|sample| sample.0 -= median);
        medians.push(median as f64);
    }
    mean_and_variance(&medians).0
}

/// Largest t of one run, the difference that would have reached the limit, and the usual time. `taken` is in the order of
/// the measurement.
fn largest_t(taken: &mut [(i64, bool)]) -> (f64, f64, f64) {
    let (mut top, mut visible) = (0.0_f64, 0.0);
    let usual = level(taken);
    taken.sort_unstable();
    for percent in CROPS {
        let [a, b] = crop(taken, percent);
        // A clear difference leaves one class only among the fastest; all samples are always judged.
        if percent < 100 && a.len().min(b.len()) < taken.len() / 20 {
            continue;
        }
        let (t, error) = welch(&a, &b);
        if t.abs() > top.abs() {
            top = t;
        }
        if percent == 90 {
            visible = LIMIT * error;
        }
    }
    (top, visible, usual)
}

fn judge(largest: &[f64]) -> Outcome {
    let above = largest.iter().filter(|t| **t > LIMIT).count();
    let below = largest.iter().filter(|t| **t < -LIMIT).count();
    match (above, below) {
        (0, 0) => Outcome::NotReported,
        (n, 0) | (0, n) if n + 1 >= largest.len() => Outcome::Reported,
        _ => Outcome::Inconclusive,
    }
}

pub fn measure(samples: usize, sampler: &mut Sampler) -> Measurement {
    let (mut largest, mut visible, mut usual) = (Vec::new(), 0.0, 0.0);
    for _ in 0..RUNS {
        let mut order = vec![0_u8; samples];
        getrandom::fill(&mut order).expect("random numbers");
        // The first samples warm the caches.
        (0..samples / 10).for_each(|i| _ = sampler(i % 2 == 0));
        let mut taken: Vec<(i64, bool)> = order
            .iter()
            .map(|byte| byte & 1 == 1)
            .map(|class| (sampler(class), class))
            .collect();
        let top;
        (top, visible, usual) = largest_t(&mut taken);
        largest.push(top);
    }
    let outcome = judge(&largest);
    Measurement {
        outcome,
        largest,
        visible,
        usual,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_of_a_known_example() {
        let a: Vec<f64> = (0..30).map(f64::from).collect();
        let b: Vec<f64> = (0..30).map(|v| f64::from(v) + 10.0).collect();
        // Variance 77.5 each: -10 / sqrt(2 * 77.5 / 30).
        assert!((welch(&a, &b).0 + 4.3994).abs() < 0.001);
    }

    #[test]
    fn a_crop_keeps_equal_times_together() {
        let samples = [(1, false), (1, true), (2, false), (2, true), (3, true)];
        assert_eq!(crop(&samples, 60), [vec![1.0, 2.0], vec![1.0, 2.0]]);
    }

    #[test]
    fn only_a_repeated_difference_is_reported() {
        assert_eq!(judge(&[9.0, 8.0, 7.0, 1.0, 9.0]), Outcome::Reported);
        assert_eq!(judge(&[9.0, 1.0, 0.0, 1.0, 1.0]), Outcome::Inconclusive);
        assert_eq!(judge(&[9.0, -9.0, 9.0, 9.0, 9.0]), Outcome::Inconclusive);
        assert_eq!(judge(&[1.0, -2.0, 4.0, 0.0, 1.0]), Outcome::NotReported);
    }

    #[test]
    fn a_change_of_speed_does_not_turn_the_sign() {
        for slow_from in [2000, 4000, 7000, 10_000] {
            // The second class takes 20 ns longer; from `slow_from` on everything takes 300 ns longer.
            let mut taken: Vec<_> = (0..10_000_i64)
                .map(|i| {
                    let (class, noise) = (i * 7919 % 13 < 6, i * 31 % 11);
                    let slow = 300 * i64::from(i >= slow_from);
                    (5000 + slow + 20 * i64::from(class) + noise, class)
                })
                .collect();
            let (t, _, _) = largest_t(&mut taken);
            assert!(t < -LIMIT, "slow from {slow_from}: t = {t}");
        }
    }
}
