/** The case list of the c-abi harness and the helpers the case files share. */
#ifndef BENCH_C_ABI_CASES_H
#define BENCH_C_ABI_CASES_H

#include <stddef.h>
#include <stdint.h>

#include "bench.h"
#include "engine.h"

#define KIB ((size_t)1024)
#define MIB ((size_t)1048576)

/** One timed C ABI operation; ctx belongs to the case for the whole run. */
typedef struct {
    const char* op;
    size_t size;
    const char* notes;
    bench_body body;
    void* ctx;
} c_case;

/** Appends a case to the list run_cases times. */
void add_case(const char* op, size_t size, const char* notes, bench_body body, void* ctx);

/** Fresh random bytes on the heap, kept for the whole run. */
uint8_t* random_bytes(size_t n);

/** Stops the run with a message when a correctness check fails. */
void require(int ok, const char* what);

/** Whether the n bytes at p spell the lowercase hex string. */
int equals_hex(const uint8_t* p, size_t n, const char* hex);

/** Folds a result buffer's first byte into bench_sink and frees it. */
void take(CryptoBuffer* buf);

void add_symmetric_cases(void);
void add_asymmetric_cases(void);
void add_post_quantum_cases(void);

/** The flow-* workflows. */
void add_flow_cases(void);

#endif
