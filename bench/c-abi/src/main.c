/**
 * The c-abi harness: the CipherBird operations of the core harness, called
 * through the C ABI of the engine CIPHERBIRD_LIBRARY names, so the cost of
 * the C++-to-C boundary (argument checks, malloc'd result buffers, wiping
 * frees, the thread-local error slot) shows next to the core numbers.
 *
 *     CIPHERBIRD_LIBRARY=/abs/libcipherbird.dylib bench_c_abi [--quick] --out FILE
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cases.h"

static c_case* cases;
static size_t case_count, case_cap;

void add_case(const char* op, size_t size, const char* notes, bench_body body, void* ctx) {
    if (case_count == case_cap) {
        case_cap = case_cap ? case_cap * 2 : 32;
        cases = realloc(cases, case_cap * sizeof *cases);
        require(cases != NULL, "allocating the case list");
    }
    c_case c = {op, size, notes, body, ctx};
    cases[case_count++] = c;
}

uint8_t* random_bytes(size_t n) {
    uint8_t* p = malloc(n ? n : 1);
    require(p != NULL, "allocating an input");
    arc4random_buf(p, n);
    return p;
}

void require(int ok, const char* what) {
    if (ok) return;
    fprintf(stderr, "correctness check failed: %s\n", what);
    exit(1);
}

int equals_hex(const uint8_t* p, size_t n, const char* hex) {
    if (strlen(hex) != 2 * n) return 0;
    char pair[3];
    for (size_t i = 0; i < n; ++i) {
        snprintf(pair, sizeof pair, "%02x", p[i]);
        if (memcmp(pair, hex + 2 * i, 2) != 0) return 0;
    }
    return 1;
}

void take(CryptoBuffer* buf) {
    bench_sink = (uint8_t)(bench_sink ^ buf->data[0]);
    cb.buffer_free(buf);
}

static int usage(void) {
    fprintf(stderr, "usage: CIPHERBIRD_LIBRARY=PATH bench_c_abi [--quick] --out FILE\n");
    return 2;
}

int main(int argc, char** argv) {
    int quick = 0;
    const char* out_path = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--quick") == 0) quick = 1;
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else return usage();
    }
    const char* library = getenv("CIPHERBIRD_LIBRARY");
    if (!out_path || !library || !*library) return usage();
    cb_load(library);
    cb_ok(cb.init(), "cipherbird_init");

    add_symmetric_cases();
    add_asymmetric_cases();
    add_post_quantum_cases();
    add_flow_cases();
    fprintf(stderr, "engine %s from %s: all correctness checks passed; timing %zu cases\n", cb.version(), library,
            case_count);

    FILE* out = fopen(out_path, "w");
    if (!out) {
        perror(out_path);
        return 1;
    }
    bench_plan plan = quick ? bench_plan_quick() : bench_plan_full();
    for (size_t i = 0; i < case_count; ++i) {
        c_case* c = &cases[i];
        bench_result res = bench_measure(&plan, c->body, c->ctx);
        bench_record rec = {"c-abi", "c", "cipherbird", cb.version(), c->op, c->size, c->notes};
        bench_write(out, &rec, res);
        fprintf(stderr, "%-28s %8zu %14.1f ns\n", c->op, c->size, res.ns_per_op);
    }
    fclose(out);
    return 0;
}
