/** OpenSSL libcrypto as a Stack for the flow-* operations. */
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include "flows.hpp"
#include "openssl_pkey.hpp"

namespace bench {

namespace {

using Bytes = std::vector<uint8_t>;

constexpr std::size_t NONCE = 12, TAG = 16;

int len(View v) { return static_cast<int>(v.size()); }

/** One cipher context per thread; the key is set per message, as a server with many sessions does. */
EVP_CIPHER_CTX* cipher_ctx() {
    thread_local std::shared_ptr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    return ctx.get();
}

EVP_MD_CTX* md_ctx() {
    thread_local std::shared_ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    return ctx.get();
}

/** The signing context, cleared of the previous algorithm. */
EVP_MD_CTX* sign_ctx() {
    thread_local std::shared_ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(EVP_MD_CTX_reset(ctx.get()) == 1, "openssl flow context");
    return ctx.get();
}

struct OpenSslStack {
    std::shared_ptr<EVP_CIPHER> gcm{EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr), EVP_CIPHER_free};
    std::shared_ptr<EVP_MD> sha{EVP_MD_fetch(nullptr, "SHA256", nullptr), EVP_MD_free};
    std::shared_ptr<EVP_KDF> argon{EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free};
    std::shared_ptr<EVP_KDF> hkdf{EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free};
    Pkey ed = generate(keygen_ctx("ED25519", nullptr).get());
    Pkey p256 = generate(keygen_ctx("EC", "P-256").get());
    Pkey kem = generate(keygen_ctx("X25519MLKEM768", nullptr).get());

    Bytes derive(View password, View salt) {
        std::shared_ptr<EVP_KDF_CTX> ctx(EVP_KDF_CTX_new(argon.get()), EVP_KDF_CTX_free);
        uint32_t iter = 3, memcost = 65536, lanes = 1, threads = 1;
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<uint8_t*>(password.data()), password.size()),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size()),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads), OSSL_PARAM_construct_end()};
        Bytes out(32);
        require(ctx && EVP_KDF_derive(ctx.get(), out.data(), 32, params) == 1, "openssl flow argon2id");
        return out;
    }

    Bytes seal(View key, View msg) {
        Bytes out(NONCE + msg.size() + TAG);
        int n = 0, f = 0;
        auto* ctx = cipher_ctx();
        require(RAND_bytes(out.data(), NONCE) == 1 && EVP_EncryptInit_ex2(ctx, gcm.get(), key.data(), out.data(), nullptr) == 1 &&
                    EVP_EncryptUpdate(ctx, out.data() + NONCE, &n, msg.data(), len(msg)) == 1 &&
                    EVP_EncryptFinal_ex(ctx, out.data() + NONCE + n, &f) == 1 &&
                    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG, out.data() + NONCE + msg.size()) == 1, "openssl flow seal");
        return out;
    }

    Bytes open(View key, View ct) {
        const std::size_t size = ct.size() - NONCE - TAG;
        Bytes out(size);
        int n = 0, f = 0;
        auto* ctx = cipher_ctx();
        require(EVP_DecryptInit_ex2(ctx, gcm.get(), key.data(), ct.data(), nullptr) == 1 &&
                    EVP_DecryptUpdate(ctx, out.data(), &n, ct.data() + NONCE, static_cast<int>(size)) == 1 &&
                    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG, const_cast<uint8_t*>(ct.data() + NONCE + size)) == 1 &&
                    EVP_DecryptFinal_ex(ctx, out.data() + n, &f) == 1, "openssl flow open");
        return out;
    }

    Bytes sha256(View msg) {
        Bytes out(32);
        unsigned int n = 0;
        require(EVP_DigestInit_ex2(md_ctx(), sha.get(), nullptr) == 1 && EVP_DigestUpdate(md_ctx(), msg.data(), msg.size()) == 1 &&
                    EVP_DigestFinal_ex(md_ctx(), out.data(), &n) == 1, "openssl flow sha256");
        return out;
    }

    static Bytes pk_sign(const Pkey& key, const char* md, std::size_t cap, View msg) {
        Bytes out(cap);
        auto* ctx = sign_ctx();
        require(EVP_DigestSignInit_ex(ctx, nullptr, md, nullptr, nullptr, key.get(), nullptr) == 1 &&
                    EVP_DigestSign(ctx, out.data(), &cap, msg.data(), msg.size()) == 1, "openssl flow sign");
        out.resize(cap);
        return out;
    }

    static bool pk_verify(const Pkey& key, const char* md, View msg, View sig) {
        auto* ctx = sign_ctx();
        return EVP_DigestVerifyInit_ex(ctx, nullptr, md, nullptr, nullptr, key.get(), nullptr) == 1 &&
               EVP_DigestVerify(ctx, sig.data(), sig.size(), msg.data(), msg.size()) == 1;
    }

    Bytes sign(View msg) { return pk_sign(ed, nullptr, 64, msg); }
    bool verify(View msg, View sig) { return pk_verify(ed, nullptr, msg, sig); }
    Bytes sign_p256(View msg) { return pk_sign(p256, "SHA256", 72, msg); }
    bool verify_p256(View msg, View sig) { return pk_verify(p256, "SHA256", msg, sig); }

    /** HKDF-SHA256 over the two concatenated shared secrets. */
    Bytes combine(Bytes secrets) {
        std::shared_ptr<EVP_KDF_CTX> ctx(EVP_KDF_CTX_new(hkdf.get()), EVP_KDF_CTX_free);
        char md[] = "SHA256";
        OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md, 0),
                               OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secrets.data(), secrets.size()),
                               OSSL_PARAM_construct_end()};
        Bytes out(32);
        require(ctx && EVP_KDF_derive(ctx.get(), out.data(), 32, params) == 1, "openssl flow hkdf");
        return out;
    }

    std::pair<Bytes, Bytes> encaps() {
        PkeyCtx ctx = ctx_for(kem);
        std::size_t ct_len = 0, ss_len = 0;
        require(EVP_PKEY_encapsulate_init(ctx.get(), nullptr) == 1 &&
                    EVP_PKEY_encapsulate(ctx.get(), nullptr, &ct_len, nullptr, &ss_len) == 1, "openssl flow encaps setup");
        Bytes ct(ct_len), ss(ss_len);
        require(EVP_PKEY_encapsulate(ctx.get(), ct.data(), &ct_len, ss.data(), &ss_len) == 1, "openssl flow encaps");
        return {std::move(ct), combine(std::move(ss))};
    }

    Bytes decaps(View ct) {
        PkeyCtx ctx = ctx_for(kem);
        Bytes ss(64);
        std::size_t ss_len = ss.size();
        require(EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1 &&
                    EVP_PKEY_decapsulate(ctx.get(), ss.data(), &ss_len, ct.data(), ct.size()) == 1, "openssl flow decaps");
        return combine(std::move(ss));
    }
};

}

void add_openssl_flows(Cases& cases) {
    add_flows(cases, "openssl", OpenSSL_version(OPENSSL_VERSION_STRING), std::make_shared<OpenSslStack>(),
              "EVP with algorithms fetched once; the hybrid KEM is X25519MLKEM768 with HKDF-SHA256");
}

}
