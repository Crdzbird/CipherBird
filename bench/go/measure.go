package main

import (
	"runtime"
	"sort"
	"time"
)

// Plan fixes how long one operation is warmed up and timed.
type Plan struct {
	Warmup     time.Duration
	Total      time.Duration
	Batch      time.Duration
	MinBatches int
}

// FullPlan is the bench/README.md rule: at least 0.2 s of warm-up, then
// batches until 1 s has passed and at least 5 batches ran.
var FullPlan = Plan{Warmup: 200 * time.Millisecond, Total: time.Second, Batch: 100 * time.Millisecond, MinBatches: 5}

// QuickPlan spends about 0.1 s per operation, for validating the harness.
var QuickPlan = Plan{Warmup: 20 * time.Millisecond, Total: 80 * time.Millisecond, Batch: 15 * time.Millisecond, MinBatches: 5}

// Result is the median batch of one measured operation.
type Result struct {
	Iters   int
	NsPerOp float64
}

// Measure warms run up, sizes a batch from the warm-up rate and returns the
// median nanoseconds per iteration over the timed batches. An operation
// slower than a batch runs one iteration per batch.
func Measure(plan Plan, run func(n int)) Result {
	runtime.GC()
	perOp := warmup(plan.Warmup, run)
	iters := int(float64(plan.Batch) / perOp)
	if iters < 1 {
		iters = 1
	}
	var samples []float64
	var spent time.Duration
	for spent < plan.Total || len(samples) < plan.MinBatches {
		start := time.Now()
		run(iters)
		elapsed := time.Since(start)
		spent += elapsed
		samples = append(samples, float64(elapsed.Nanoseconds())/float64(iters))
	}
	return Result{Iters: iters, NsPerOp: median(samples)}
}

func warmup(budget time.Duration, run func(n int)) float64 {
	var spent time.Duration
	n := 1
	for {
		start := time.Now()
		run(n)
		elapsed := time.Since(start)
		spent += elapsed
		if spent >= budget {
			return float64(elapsed.Nanoseconds()) / float64(n)
		}
		n *= 2
	}
}

func median(xs []float64) float64 {
	sort.Float64s(xs)
	mid := len(xs) / 2
	if len(xs)%2 == 1 {
		return xs[mid]
	}
	return (xs[mid-1] + xs[mid]) / 2
}
