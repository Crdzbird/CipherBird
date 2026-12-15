/**
 * The flow-* operations of bench/README.md, written once over a Stack: a
 * type with the same functions for every library, so each library does the
 * same work in the same order.
 */
#pragma once

#include <algorithm>
#include <array>
#include <span>
#include <thread>

#include "suite.hpp"

namespace bench {

using View = std::span<const uint8_t>;

inline constexpr std::size_t FLOW_THREADS = 8;
inline constexpr std::size_t FLOW_LEAVES = 1024;
inline constexpr std::size_t FLOW_LEAF = 64;
inline constexpr std::size_t FLOW_CHUNK = 64 * KiB;

inline View view(const std::vector<uint8_t>& v) { return v; }
template <class T>
View view(const T& v) { return v.span(); }

inline void append(std::vector<uint8_t>& to, View from) { to.insert(to.end(), from.begin(), from.end()); }
inline bool same(View a, View b) { return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin()); }

/** Derive a key from a password, encrypt the file; derive again and decrypt. */
template <class S>
void flow_password_file(S& s, View password, View salt, View file) {
    auto sealed = s.seal(view(s.derive(password, salt)), file);
    auto back = s.open(view(s.derive(password, salt)), view(sealed));
    require(view(back).size() == file.size(), "flow-password-file");
    consume(view(back).data());
}

/** Encrypt and sign a message; verify and decrypt it. */
template <class S>
void flow_signed_message(S& s, View key, View msg) {
    auto sealed = s.seal(key, msg);
    auto sig = s.sign(view(sealed));
    require(s.verify(view(sealed), view(sig)), "flow-signed-message");
    consume(view(s.open(key, view(sealed))).data());
}

/** The same message under a fresh key from a hybrid post-quantum KEM. */
template <class S>
void flow_pq_message(S& s, View msg) {
    auto [ct, key] = s.encaps();
    auto sealed = s.seal(view(key), msg);
    auto sig = s.sign(view(sealed));
    require(s.verify(view(sealed), view(sig)), "flow-pq-message verifies");
    auto back = s.open(view(s.decaps(view(ct))), view(sealed));
    require(view(back).size() == msg.size(), "flow-pq-message opens");
    consume(view(back).data());
}

/** Encrypt in chunks, hash and sign the result; then check and restore it. */
template <class S>
void flow_encrypted_backup(S& s, View key, View data) {
    std::vector<uint8_t> archive, restored;
    const std::size_t chunks = data.size() / FLOW_CHUNK;
    archive.reserve(data.size() + chunks * 64);
    restored.reserve(data.size());
    for (std::size_t i = 0; i < chunks; ++i) append(archive, view(s.seal(key, data.subspan(i * FLOW_CHUNK, FLOW_CHUNK))));
    auto sig = s.sign(view(s.sha256(archive)));
    require(s.verify(view(s.sha256(archive)), view(sig)), "flow-encrypted-backup");
    const std::size_t sealed = archive.size() / chunks;
    for (std::size_t i = 0; i < chunks; ++i) append(restored, view(s.open(key, View(archive).subspan(i * sealed, sealed))));
    require(restored.size() == data.size(), "flow-encrypted-backup restores");
    consume(restored.data());
}

/** The root of a binary SHA-256 tree. */
template <class S>
std::vector<uint8_t> merkle_root(S& s, View leaves) {
    std::vector<uint8_t> level;
    for (std::size_t i = 0; i < leaves.size(); i += FLOW_LEAF) append(level, view(s.sha256(leaves.subspan(i, FLOW_LEAF))));
    while (level.size() > 32) {
        std::vector<uint8_t> next;
        next.reserve(level.size() / 2);
        for (std::size_t i = 0; i < level.size(); i += 64) append(next, view(s.sha256(View(level).subspan(i, 64))));
        level = std::move(next);
    }
    return level;
}

/** One API request: decrypt it, hash it, encrypt and sign the answer. */
template <class S>
uint8_t flow_request(S& s, View key, View request) {
    auto body = s.open(key, request);
    auto digest = s.sha256(view(body));
    auto answer = s.seal(key, view(body));
    auto sig = s.sign(view(answer));
    return static_cast<uint8_t>(view(digest)[0] ^ view(sig)[0]);
}

/** n requests shared by FLOW_THREADS threads; one iteration is one request. */
template <class S>
void flow_parallel(S& s, View key, View request, uint64_t n) {
    std::array<std::thread, FLOW_THREADS> threads;
    std::array<uint8_t, FLOW_THREADS> sinks{};
    for (std::size_t t = 0; t < FLOW_THREADS; ++t) {
        const uint64_t mine = n / FLOW_THREADS + (t < n % FLOW_THREADS ? 1 : 0);
        threads[t] = std::thread([&, t, mine] {
            uint8_t sink = 0;
            for (uint64_t i = 0; i < mine; ++i) sink = static_cast<uint8_t>(sink ^ flow_request(s, key, request));
            sinks[t] = sink;
        });
    }
    for (auto& t : threads) t.join();
    consume(sinks.data());
}

/** Adds every flow the stack can run. The Merkle root is checked against reference. */
template <class S>
void add_flows(Cases& cases, const std::string& lib, const std::string& version, std::shared_ptr<S> s, const char* notes) {
    auto add = [&](const char* op, std::size_t size, std::function<void(uint64_t)> body) {
        cases.push_back({lib, version, op, size, notes, std::move(body)});
    };
    auto key = random_bytes(32), msg = random_bytes(KiB);
    auto sealed = s->seal(view(key), view(msg));
    auto opened = s->open(view(key), view(sealed));
    require(same(view(opened), view(msg)), lib + " flow seal and open");
    auto [ct, shared] = s->encaps();
    auto recovered = s->decaps(view(ct));
    require(same(view(shared), view(recovered)), lib + " flow kem sides agree");

    auto password = random_bytes(32), salt = random_bytes(16), file = random_bytes(MiB);
    add("flow-password-file", MiB, loop([=] { flow_password_file(*s, password, salt, file); }));
    add("flow-signed-message", KiB, loop([=] { flow_signed_message(*s, key, msg); }));
    add("flow-pq-message", KiB, loop([=] { flow_pq_message(*s, msg); }));
    add("flow-encrypted-backup", 16 * MiB, loop([=, data = random_bytes(16 * MiB)] { flow_encrypted_backup(*s, key, data); }));

    const std::vector<uint8_t> zeros(FLOW_LEAVES * FLOW_LEAF);
    require(equals_hex(merkle_root(*s, zeros).data(), 32, MERKLE_ZERO_ROOT), lib + " flow merkle root");
    add("flow-merkle-tree", FLOW_LEAVES * FLOW_LEAF,
        loop([=, leaves = random_bytes(FLOW_LEAVES * FLOW_LEAF)] { consume(merkle_root(*s, leaves).data()); }));

    auto token = random_bytes(256);
    auto token_sig = s->sign_p256(view(token));
    if (!view(token_sig).empty()) {
        require(s->verify_p256(view(token), view(token_sig)), lib + " flow token verifies");
        add("flow-token-es256", 256, loop([=] {
                auto sig = s->sign_p256(view(token));
                require(s->verify_p256(view(token), view(sig)), "flow-token-es256");
            }));
    }
    std::vector<uint8_t> request(view(sealed).begin(), view(sealed).end());
    add("flow-parallel-api", KiB, [=](uint64_t n) { flow_parallel(*s, key, request, n); });
}

}
