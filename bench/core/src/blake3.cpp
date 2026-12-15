/** The BLAKE3 C library called directly. CipherBird's BLAKE3 is this code. */
#include <blake3.h>

#include "suite.hpp"

namespace bench {

namespace {

void hash(const std::vector<uint8_t>& msg, uint8_t* out) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, msg.data(), msg.size());
    blake3_hasher_finalize(&h, out, BLAKE3_OUT_LEN);
}

}

void add_blake3(Cases& cases) {
    uint8_t d[BLAKE3_OUT_LEN];
    hash(ABC, d);
    require(equals_hex(d, sizeof d, BLAKE3_ABC), "blake3(abc)");
    for (std::size_t size : {KiB, MiB}) {
        cases.push_back({"blake3", blake3_version(), "blake3-256", size, "single-threaded blake3_hasher",
                         loop([msg = random_bytes(size), out = std::vector<uint8_t>(BLAKE3_OUT_LEN)]() mutable {
                             hash(msg, out.data());
                             consume(out.data());
                         })});
    }
}

}
