"""Times one operation the way bench/README.md asks: warm up, size a batch so
about ten fit in the time budget, run batches until the budget has passed and
enough batches ran, and report the median batch."""
import statistics
import time
from typing import Callable, NamedTuple


class Plan(NamedTuple):
    """How long to warm up and to measure, in nanoseconds, and the fewest batches."""

    warmup_ns: int
    total_ns: int
    min_batches: int


def plan(quick: bool) -> Plan:
    """The full run, or the rough --quick run used to validate a harness."""
    if quick:
        return Plan(20_000_000, 100_000_000, 3)
    return Plan(200_000_000, 1_000_000_000, 5)


def _loop(fn: Callable[[], object], n: int) -> int:
    start = time.perf_counter_ns()
    for _ in range(n):
        fn()
    return time.perf_counter_ns() - start


def measure(fn: Callable[[], object], p: Plan) -> tuple[int, float]:
    """Measures fn under plan p; returns (iterations per batch, median ns per op)."""
    warm_iters = warm_ns = 0
    while warm_ns < p.warmup_ns:
        n = max(1, warm_iters)
        warm_ns += _loop(fn, n)
        warm_iters += n
    iters = max(1, int(p.total_ns / 10 / (warm_ns / warm_iters)))
    per_op = []
    spent = 0
    while spent < p.total_ns or len(per_op) < p.min_batches:
        ns = _loop(fn, iters)
        spent += ns
        per_op.append(ns / iters)
    return iters, statistics.median(per_op)
