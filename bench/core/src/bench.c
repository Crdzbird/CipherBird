/** The timing loop and JSON record writer declared in bench.h. */
#include "bench.h"

#include <stdlib.h>
#include <time.h>

volatile uint8_t bench_sink;

bench_plan bench_plan_full(void) {
    bench_plan p = {0.2, 1.0, 0.1, 5};
    return p;
}

bench_plan bench_plan_quick(void) {
    bench_plan p = {0.02, 0.1, 0.01, 5};
    return p;
}

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int compare_doubles(const void* a, const void* b) {
    double x = *(const double*)a;
    double y = *(const double*)b;
    return (x > y) - (x < y);
}

static double median(double* values, size_t n) {
    qsort(values, n, sizeof *values, compare_doubles);
    if (n % 2 == 1) return values[n / 2];
    return (values[n / 2 - 1] + values[n / 2]) / 2.0;
}

/** Doubles the batch until the warm-up time has passed; returns ns per op of the last batch. */
static double warm_up(const bench_plan* plan, bench_body body, void* ctx) {
    double start = now_ns();
    uint64_t n = 1;
    double per_op = 0.0;
    for (;;) {
        double t0 = now_ns();
        body(ctx, n);
        double t1 = now_ns();
        per_op = (t1 - t0) / (double)n;
        if (t1 - start >= plan->warmup_s * 1e9) return per_op;
        n *= 2;
    }
}

bench_result bench_measure(const bench_plan* plan, bench_body body, void* ctx) {
    double per_op = warm_up(plan, body, ctx);
    double wanted = plan->batch_s * 1e9 / (per_op > 0.0 ? per_op : 1.0);
    uint64_t iters = wanted < 1.0 ? 1 : (uint64_t)wanted;
    size_t cap = 64, count = 0;
    double* samples = malloc(cap * sizeof *samples);
    if (!samples) abort();
    double start = now_ns();
    while (count < (size_t)plan->min_batches || now_ns() - start < plan->total_s * 1e9) {
        double t0 = now_ns();
        body(ctx, iters);
        double t1 = now_ns();
        if (count == cap) {
            cap *= 2;
            samples = realloc(samples, cap * sizeof *samples);
            if (!samples) abort();
        }
        samples[count++] = (t1 - t0) / (double)iters;
    }
    bench_result res = {iters, median(samples, count)};
    free(samples);
    return res;
}

static void write_string(FILE* out, const char* s) {
    fputc('"', out);
    for (; s && *s; ++s) {
        if (*s == '"' || *s == '\\') fputc('\\', out);
        fputc(*s, out);
    }
    fputc('"', out);
}

static void write_field(FILE* out, const char* name, const char* value) {
    fprintf(out, "\"%s\":", name);
    write_string(out, value);
    fputc(',', out);
}

void bench_write(FILE* out, const bench_record* rec, bench_result res) {
    fputc('{', out);
    write_field(out, "harness", rec->harness);
    write_field(out, "lang", rec->lang);
    write_field(out, "lib", rec->lib);
    write_field(out, "lib_version", rec->lib_version);
    write_field(out, "op", rec->op);
    fprintf(out, "\"size\":%zu,\"iters\":%llu,\"ns_per_op\":%.1f,", rec->size,
            (unsigned long long)res.iters, res.ns_per_op);
    if (rec->size == 0)
        fputs("\"mb_per_s\":null,", out);
    else
        fprintf(out, "\"mb_per_s\":%.1f,", (double)rec->size / res.ns_per_op * 1000.0);
    fputs("\"notes\":", out);
    write_string(out, rec->notes);
    fputs("}\n", out);
    fflush(out);
}
