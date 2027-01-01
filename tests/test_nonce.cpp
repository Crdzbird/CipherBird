/* The nonce every AEAD box carries: fresh on each call, never repeated by
 * another thread, and never shared by a forked child and its parent. */
#include "test_framework.hpp"

#include <array>
#include <set>
#include <string>
#include <thread>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace test;

namespace {

using crypto::symmetric::Aes256Gcm;
using crypto::symmetric::Aes256GcmSiv;
using crypto::symmetric::XChaCha20Poly1305;

const std::array<uint8_t, 32> kKey = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                      17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
const std::array<uint8_t, 3> kMessage = {'a', 'b', 'c'};

template <class Aead>
std::string nonce_of_new_box() {
    const auto box = Aead::encrypt(std::span<const uint8_t>(kMessage), std::span<const uint8_t>(kKey));
    if (box.is_err() || box.value().size() < Aead::NONCE_BYTES) return {};
    return std::string(box.value().begin(), box.value().begin() + Aead::NONCE_BYTES);
}

template <class Aead>
void check_unique_across_threads() {
    std::set<std::string> seen;
    for (int i = 0; i < 2000; ++i) {
        const std::string n = nonce_of_new_box<Aead>();
        REQUIRE(n.size() == Aead::NONCE_BYTES);
        CHECK(seen.insert(n).second);
    }
    std::vector<std::vector<std::string>> per(4);
    std::vector<std::thread> threads;
    for (auto& mine : per)
        threads.emplace_back([&mine] { for (int i = 0; i < 500; ++i) mine.push_back(nonce_of_new_box<Aead>()); });
    for (auto& thread : threads) thread.join();
    for (const auto& mine : per)
        for (const auto& n : mine) CHECK(n.size() == Aead::NONCE_BYTES && seen.insert(n).second);
}

template <class Aead>
void check_fork_child_differs() {
#if defined(__unix__) || defined(__APPLE__)
    REQUIRE(nonce_of_new_box<Aead>().size() == Aead::NONCE_BYTES);
    int fds[2];
    REQUIRE(pipe(fds) == 0);
    const pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(fds[0]);
        const std::string n = nonce_of_new_box<Aead>();
        const ssize_t w = write(fds[1], n.data(), n.size());
        _exit(w == static_cast<ssize_t>(Aead::NONCE_BYTES) ? 0 : 1);
    }
    close(fds[1]);
    const std::string mine = nonce_of_new_box<Aead>();
    std::string theirs(Aead::NONCE_BYTES, '\0');
    std::size_t got = 0;
    while (got < theirs.size()) {
        const ssize_t r = read(fds[0], theirs.data() + got, theirs.size() - got);
        if (r <= 0) break;
        got += static_cast<std::size_t>(r);
    }
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    REQUIRE(got == theirs.size());
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(theirs != mine);
#endif
}

}

TEST("nonce/fresh-nonce-fills-the-whole-buffer") {
    for (const std::size_t len : {std::size_t{12}, std::size_t{24}, std::size_t{32}, std::size_t{64}}) {
        std::vector<uint8_t> seen_nonzero(len, 0);
        std::vector<uint8_t> first(len), second(len);
        crypto::detail::fresh_nonce(first.data(), len);
        crypto::detail::fresh_nonce(second.data(), len);
        CHECK(first != second);
        for (int round = 0; round < 64; ++round) {
            std::vector<uint8_t> n(len, 0);
            crypto::detail::fresh_nonce(n.data(), len);
            for (std::size_t i = 0; i < len; ++i) seen_nonzero[i] |= n[i];
        }
        for (const uint8_t byte : seen_nonzero) CHECK(byte != 0);
    }
    uint8_t guard[4] = {0xA5, 0xA5, 0xA5, 0xA5};
    crypto::detail::fresh_nonce(guard, 0);
    CHECK(guard[0] == 0xA5 && guard[3] == 0xA5);
}

TEST("nonce/xchacha20-unique-across-threads") { check_unique_across_threads<XChaCha20Poly1305>(); }

TEST("nonce/aes256gcm-unique-across-threads") {
    if (!Aes256Gcm::is_available()) return;
    check_unique_across_threads<Aes256Gcm>();
}

TEST("nonce/aes256gcmsiv-unique-across-threads") { check_unique_across_threads<Aes256GcmSiv>(); }

TEST("nonce/xchacha20-fork-child-never-repeats-parent") { check_fork_child_differs<XChaCha20Poly1305>(); }

TEST("nonce/aes256gcm-fork-child-never-repeats-parent") {
    if (!Aes256Gcm::is_available()) return;
    check_fork_child_differs<Aes256Gcm>();
}

void run_tests_nonce() {
    RUN("nonce/fresh-nonce-fills-the-whole-buffer");
    RUN("nonce/xchacha20-unique-across-threads");
    RUN("nonce/aes256gcm-unique-across-threads");
    RUN("nonce/aes256gcmsiv-unique-across-threads");
    RUN("nonce/xchacha20-fork-child-never-repeats-parent");
    RUN("nonce/aes256gcm-fork-child-never-repeats-parent");
}
