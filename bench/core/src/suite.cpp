/** The helpers declared in suite.hpp. */
#include "suite.hpp"

#include <cstring>
#include <sodium.h>

namespace bench {

std::vector<uint8_t> random_bytes(std::size_t n) {
    std::vector<uint8_t> v(n);
    randombytes_buf(v.data(), n);
    return v;
}

bool equals_hex(const uint8_t* p, std::size_t n, const char* hex) {
    if (std::strlen(hex) != 2 * n) return false;
    std::vector<char> text(2 * n + 1);
    sodium_bin2hex(text.data(), text.size(), p, n);
    return std::memcmp(text.data(), hex, 2 * n) == 0;
}

}
