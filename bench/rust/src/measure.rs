//! Warm-up, batch sizing and the median, as bench/README.md fixes them.
use std::time::{Duration, Instant};

/// How long one operation is warmed up and timed.
pub struct Plan {
    pub warmup: Duration,
    pub total: Duration,
    pub batch: Duration,
    pub min_batches: usize,
}

/// The bench/README.md rule: at least 0.2 s of warm-up, then batches until
/// 1 s has passed and at least 5 batches ran.
pub const FULL: Plan = Plan {
    warmup: Duration::from_millis(200),
    total: Duration::from_secs(1),
    batch: Duration::from_millis(100),
    min_batches: 5,
};

/// About 0.1 s per operation, for validating the harness.
pub const QUICK: Plan = Plan {
    warmup: Duration::from_millis(20),
    total: Duration::from_millis(80),
    batch: Duration::from_millis(15),
    min_batches: 5,
};

/// The median batch of one measured operation.
pub struct Measured {
    pub iters: u64,
    pub ns_per_op: f64,
}

/// Warms `run` up, sizes a batch from the warm-up rate and returns the median
/// nanoseconds per iteration over the timed batches. An operation slower than
/// a batch runs one iteration per batch.
pub fn measure(plan: &Plan, run: &mut dyn FnMut(u64)) -> Measured {
    let per_op = warmup(plan.warmup, run);
    let iters = ((plan.batch.as_nanos() as f64 / per_op) as u64).max(1);
    let mut samples = Vec::new();
    let mut spent = Duration::ZERO;
    while spent < plan.total || samples.len() < plan.min_batches {
        let start = Instant::now();
        run(iters);
        let elapsed = start.elapsed();
        spent += elapsed;
        samples.push(elapsed.as_nanos() as f64 / iters as f64);
    }
    Measured { iters, ns_per_op: median(&mut samples) }
}

fn warmup(budget: Duration, run: &mut dyn FnMut(u64)) -> f64 {
    let mut spent = Duration::ZERO;
    let mut n = 1;
    loop {
        let start = Instant::now();
        run(n);
        let elapsed = start.elapsed();
        spent += elapsed;
        if spent >= budget {
            return elapsed.as_nanos() as f64 / n as f64;
        }
        n *= 2;
    }
}

fn median(xs: &mut [f64]) -> f64 {
    xs.sort_by(|a, b| a.total_cmp(b));
    let mid = xs.len() / 2;
    if xs.len() % 2 == 1 {
        return xs[mid];
    }
    (xs[mid - 1] + xs[mid]) / 2.0
}
