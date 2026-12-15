/**
 * The core harness: CipherBird's header-only C++ API against OpenSSL
 * libcrypto, libsodium, liboqs, the BLAKE3 C library, blst and
 * libsecp256k1 called directly. Every library is checked for correctness
 * first; then every case runs, grouped by operation, and one JSON line per
 * case goes to the --out file.
 *
 *     bench_core [--quick] --out bench/results/raw/core.jsonl
 */
#include <algorithm>
#include <cstring>
#include <sodium.h>

#include "suite.hpp"

namespace {

const std::vector<std::string> OP_ORDER = {
    "sha256", "sha512", "blake2b-256", "blake3-256", "hmac-sha256",
    "chacha20poly1305-ietf", "xchacha20poly1305", "aes256gcm", "aes256gcm-open",
    "ed25519-keygen", "ed25519-sign", "ed25519-verify", "x25519",
    "p256-sign", "p256-verify", "secp256k1-sign",
    "mlkem768-keygen", "mlkem768-encaps", "mlkem768-decaps",
    "mldsa65-keygen", "mldsa65-sign", "mldsa65-verify",
    "hybrid-kem-x25519-mlkem768", "bls12381-sign", "bls12381-verify", "argon2id",
    "flow-signed-message", "flow-pq-message", "flow-token-es256", "flow-password-file",
    "flow-encrypted-backup", "flow-merkle-tree", "flow-parallel-api",
};

std::size_t rank(const bench::Case& c) {
    auto it = std::find(OP_ORDER.begin(), OP_ORDER.end(), c.op);
    return static_cast<std::size_t>(it - OP_ORDER.begin());
}

bool before(const bench::Case& a, const bench::Case& b) {
    if (rank(a) != rank(b)) return rank(a) < rank(b);
    if (a.size != b.size) return a.size < b.size;
    if ((a.lib == "cipherbird") != (b.lib == "cipherbird")) return a.lib == "cipherbird";
    return a.lib < b.lib;
}

void run_body(void* ctx, uint64_t iters) { (*static_cast<std::function<void(uint64_t)>*>(ctx))(iters); }

int usage() {
    std::fprintf(stderr, "usage: bench_core [--quick] --out FILE\n");
    return 2;
}

}

int main(int argc, char** argv) {
    bool quick = false;
    const char* out_path = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--quick") == 0) quick = true;
        else if (std::strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else return usage();
    }
    if (!out_path) return usage();
    if (sodium_init() < 0) bench::require(false, "sodium_init");

    bench::Cases cases;
    bench::add_cipherbird_symmetric(cases);
    bench::add_cipherbird_asymmetric(cases);
    bench::add_openssl(cases);
    bench::add_libsodium(cases);
    bench::add_liboqs(cases);
    bench::add_blake3(cases);
    bench::add_blst(cases);
    bench::add_secp256k1(cases);
    bench::add_cipherbird_flows(cases);
    bench::add_openssl_flows(cases);
    bench::add_libsodium_flows(cases);
    std::stable_sort(cases.begin(), cases.end(), before);
    std::fprintf(stderr, "all correctness checks passed; timing %zu cases\n", cases.size());

    FILE* out = std::fopen(out_path, "w");
    if (!out) {
        std::perror(out_path);
        return 1;
    }
    const bench_plan plan = quick ? bench_plan_quick() : bench_plan_full();
    for (auto& c : cases) {
        bench_result res = bench_measure(&plan, run_body, &c.body);
        bench_record rec{"core", "cpp", c.lib.c_str(), c.version.c_str(), c.op.c_str(), c.size, c.notes.c_str()};
        bench_write(out, &rec, res);
        std::fprintf(stderr, "%-12s %-28s %8zu %14.1f ns\n", c.lib.c_str(), c.op.c_str(), c.size, res.ns_per_op);
    }
    std::fclose(out);
    return 0;
}
