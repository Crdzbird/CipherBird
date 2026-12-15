/**
 * The timing loop and the JSON record writer shared by the core (C++) and
 * c-abi (C) harnesses. bench/README.md "The rules" fixes the method: warm
 * up, then time batches until the plan's total has passed and at least
 * min_batches ran, and report the median batch.
 */
#ifndef CIPHERBIRD_BENCH_H
#define CIPHERBIRD_BENCH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Runs the operation under test iters times. */
typedef void (*bench_body)(void* ctx, uint64_t iters);

/** How long to warm up and measure, in seconds. */
typedef struct {
    double warmup_s;
    double total_s;
    double batch_s;
    int min_batches;
} bench_plan;

/** The full run of bench/README.md: 0.2 s warm-up, 1 s of batches. */
bench_plan bench_plan_full(void);

/** The quick run: about 0.1 s per operation, for validation only. */
bench_plan bench_plan_quick(void);

/** The measured batch size and the median nanoseconds per iteration. */
typedef struct {
    uint64_t iters;
    double ns_per_op;
} bench_result;

/** Warms body up, then times batches of it as plan says. */
bench_result bench_measure(const bench_plan* plan, bench_body body, void* ctx);

/** One line of bench/results/raw/<harness>.jsonl. */
typedef struct {
    const char* harness;
    const char* lang;
    const char* lib;
    const char* lib_version;
    const char* op;
    size_t size;
    const char* notes;
} bench_record;

/** Writes rec and res as one JSON object on one line. */
void bench_write(FILE* out, const bench_record* rec, bench_result res);

/** Results are folded into this so the compiler cannot drop the work. */
extern volatile uint8_t bench_sink;

#ifdef __cplusplus
}
#endif

#endif
