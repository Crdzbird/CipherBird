#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// MolecularVault — maximum-assurance layered encryption.
//
// This is COMPOSITION of existing, individually-vetted primitives. It invents no
// new cryptography. It exists to raise the *practical* cost of decryption to the
// theoretical maximum this library can offer, defending against:
//
//   • password guessing        → Argon2id, memory-hard, caller-tunable to GiBs
//   • a single-cipher break     → cascade of two independent AEADs with
//                                 independent keys (AES-256-GCM-SIV ∘ XChaCha20)
//   • future quantum attackers  → keys may be agreed via the X25519+ML-KEM-768
//                                 hybrid KEM (harvest-now-decrypt-later defense)
//   • key/context confusion     → key-committing outer layer (UtC), so a
//                                 ciphertext binds to exactly one key
//   • tampering                 → every layer is authenticated (fails closed)
//
// Honest scope: none of this helps if the master key or passphrase leaks. Brute
// force against the *keys* is already infeasible (256-bit); the layers remove
// single points of failure and make password-derived keys expensive to attack.
//
// Wire format (self-describing, versioned):
//   magic "MVLT" | ver(1) | mode(1) | argon_ops(8 LE) | argon_mem(8 LE) |
//   salt(16) | inner_ciphertext
// where inner_ciphertext = CommittingAead( AesGcmSiv( XChaCha20( plaintext ) ) )
// bound to the AAD at every layer.
// ─────────────────────────────────────────────────────────────────────────────
#include "types.hpp"
#include "symmetric.hpp"
#include "committing.hpp"
#include "aead_siv.hpp"
#include "hash.hpp"

#include <array>
#include <cstring>
#include <sodium.h>

// The cascade's middle layer is AES-256-GCM-SIV, which requires OpenSSL. When
// OpenSSL is not compiled in, MolecularVault is simply absent (callers gate on
// its presence exactly as they do for the SIV AEAD).
#ifdef CIPHERBIRD_HAS_OPENSSL

namespace crypto {

// The composed primitives live in sub-namespaces; bring them into scope.
using hash::Argon2id;
using hash::HkdfSha256;
using symmetric::XChaCha20Poly1305;
using symmetric::Aes256GcmSiv;
using symmetric::CommittingAead;

class MolecularVault {
public:
    static constexpr std::array<uint8_t, 4> MAGIC = {'M', 'V', 'L', 'T'};
    static constexpr uint8_t  VERSION   = 1;
    static constexpr std::size_t SALT_BYTES = Argon2id::SALT_BYTES; // 16
    static constexpr std::string_view HKDF_INFO = "cryptolib/molecular-vault/v1";
    /// Argon2id counts memory in whole KiB and rounds a byte count down, so
    /// the envelope only accepts a memory cost that is a multiple of this.
    static constexpr std::size_t MEM_GRANULE = 1024;

    // Argon2id work factor. Defaults to libsodium's SENSITIVE preset; callers
    // handling high-value secrets should push mem toward 1–4 GiB. Higher = each
    // password guess costs more time AND memory, which is the only lever that
    // slows a well-funded brute-force attacker.
    struct KdfParams {
        unsigned long long ops = crypto_pwhash_OPSLIMIT_SENSITIVE;
        std::size_t        mem = crypto_pwhash_MEMLIMIT_SENSITIVE;
    };

    // ── Passphrase mode ─────────────────────────────────────────────────────
    // Seal plaintext under a passphrase. The master key is derived with
    // Argon2id(params) over a fresh random salt, then split via HKDF into two
    // independent AEAD keys for the cascade. Everything needed to open (salt,
    // Argon2id params) travels in the header; only the passphrase is secret.
    [[nodiscard]] static Result<PublicBuffer>
    seal(std::span<const uint8_t> plaintext,
         std::string_view         passphrase,
         std::span<const uint8_t> aad     = {},
         KdfParams                params  = KdfParams{crypto_pwhash_OPSLIMIT_SENSITIVE,
                                                      crypto_pwhash_MEMLIMIT_SENSITIVE}) {
        if (passphrase.empty())
            return Result<PublicBuffer>::err("MolecularVault: passphrase must not be empty");
        if (params.mem % MEM_GRANULE != 0)
            return Result<PublicBuffer>::err("MolecularVault: kdf memory must be a multiple of 1024 bytes");

        // Fresh salt per seal — never reused.
        std::array<uint8_t, SALT_BYTES> salt{};
        randombytes_buf(salt.data(), salt.size());

        auto master = Argon2id::derive_key(passphrase, salt, 32, params.ops, params.mem);
        if (master.is_err()) return Result<PublicBuffer>::err(master.error().message);

        const std::span<const uint8_t> parts[] = {plaintext};
        return sealed({}, salt, params, parts, master.value().span(), aad);
    }

    /// Open a passphrase-sealed envelope. AAD must match exactly. The header
    /// is not part of the AEAD input; it is bound because every field feeds
    /// Argon2id (salt, ops and memory in KiB), and the memory cost must be a
    /// whole number of KiB so that exactly one encoding derives the key.
    [[nodiscard]] static Result<SecureBuffer>
    open(std::span<const uint8_t> envelope,
         std::string_view         passphrase,
         std::span<const uint8_t> aad = {}) {
        std::array<uint8_t, SALT_BYTES> salt{};
        KdfParams params;
        std::span<const uint8_t> inner;
        if (auto e = unframe(envelope, salt, params, inner); e.is_err())
            return Result<SecureBuffer>::err(e.error().message);
        if (!Argon2id::within_policy(params.ops, params.mem))
            return Result<SecureBuffer>::err("MolecularVault: kdf params outside policy");

        auto master = Argon2id::derive_key(passphrase, salt, 32, params.ops, params.mem);
        if (master.is_err()) return Result<SecureBuffer>::err(master.error().message);

        return open_with_master(inner, master.value().span(), aad);
    }

    // ── Raw-key mode ────────────────────────────────────────────────────────
    // Seal/open under a caller-supplied 32-byte master key (e.g. one agreed via
    // the hybrid KEM, or a high-entropy random key). No Argon2id is applied; the
    // key is expected to already be full-entropy. The header records ops=mem=0.
    [[nodiscard]] static Result<PublicBuffer>
    seal_with_key(std::span<const uint8_t> plaintext,
                  std::span<const uint8_t> master_key,
                  std::span<const uint8_t> aad = {}) {
        if (master_key.size() != 32)
            return Result<PublicBuffer>::err("MolecularVault: master key must be 32 bytes");
        std::array<uint8_t, SALT_BYTES> salt{}; // zero salt = raw-key marker
        const std::span<const uint8_t> parts[] = {plaintext};
        return sealed({}, salt, KdfParams{0, 0}, parts, master_key, aad);
    }

    /// seal_with_key over the concatenation of `parts`, returned after a copy
    /// of `lead`: lead | envelope, built in one allocation with every part
    /// copied once, straight into place. Lets a protocol that frames the
    /// envelope, or seals a plaintext behind a header of its own, skip the
    /// intermediate buffers.
    [[nodiscard]] static Result<PublicBuffer>
    seal_parts_with_key(std::span<const uint8_t> lead,
                        std::span<const std::span<const uint8_t>> parts,
                        std::span<const uint8_t> master_key,
                        std::span<const uint8_t> aad = {}) {
        if (master_key.size() != 32)
            return Result<PublicBuffer>::err("MolecularVault: master key must be 32 bytes");
        std::array<uint8_t, SALT_BYTES> salt{};
        return sealed(lead, salt, KdfParams{0, 0}, parts, master_key, aad);
    }

    [[nodiscard]] static Result<SecureBuffer>
    open_with_key(std::span<const uint8_t> envelope,
                  std::span<const uint8_t> master_key,
                  std::span<const uint8_t> aad = {}) {
        if (master_key.size() != 32)
            return Result<SecureBuffer>::err("MolecularVault: master key must be 32 bytes");
        std::array<uint8_t, SALT_BYTES> salt{};
        KdfParams params;
        std::span<const uint8_t> inner;
        if (auto e = unframe(envelope, salt, params, inner); e.is_err())
            return Result<SecureBuffer>::err(e.error().message);
        if (!is_raw_key_header(salt, params))
            return Result<SecureBuffer>::err("MolecularVault: not a raw-key envelope");
        return open_with_master(inner, master_key, aad);
    }

    /// A raw-key envelope's header is the fixed marker ops = mem = 0 with an
    /// all-zero salt. Nothing derives from it, so any other value is refused
    /// rather than ignored, keeping one valid encoding per ciphertext.
    [[nodiscard]] static bool
    is_raw_key_header(const std::array<uint8_t, SALT_BYTES>& salt, const KdfParams& params) noexcept {
        uint8_t acc = 0;
        for (uint8_t b : salt) acc |= b;
        return acc == 0 && params.ops == 0 && params.mem == 0;
    }

    // AES-256-GCM-SIV requires OpenSSL (CIPHERBIRD_HAS_OPENSSL). Callers can check
    // before choosing MolecularVault so failures are surfaced early, not at seal.
    [[nodiscard]] static bool is_available() noexcept {
        return Aes256GcmSiv::is_available();
    }

private:
    // Split a 32-byte master into two independent 32-byte AEAD keys via HKDF.
    // Distinct info labels domain-separate the cascade layers.
    [[nodiscard]] static Result<std::pair<SecureBuffer, SecureBuffer>>
    split_keys(std::span<const uint8_t> master) {
        // extract with an empty salt (master is already high-entropy / KDF'd)
        auto prk = HkdfSha256::extract({}, master);
        if (prk.is_err())
            return Result<std::pair<SecureBuffer, SecureBuffer>>::err(prk.error().message);

        static constexpr std::string_view I1 = "cryptolib/mv/layer1-xchacha";
        static constexpr std::string_view I2 = "cryptolib/mv/layer2-gcmsiv";
        auto k1 = HkdfSha256::expand(prk.value().span(),
            {reinterpret_cast<const uint8_t*>(I1.data()), I1.size()}, 32);
        if (k1.is_err())
            return Result<std::pair<SecureBuffer, SecureBuffer>>::err(k1.error().message);
        auto k2 = HkdfSha256::expand(prk.value().span(),
            {reinterpret_cast<const uint8_t*>(I2.data()), I2.size()}, 32);
        if (k2.is_err())
            return Result<std::pair<SecureBuffer, SecureBuffer>>::err(k2.error().message);

        return Result<std::pair<SecureBuffer, SecureBuffer>>::ok(
            std::make_pair(std::move(k1.value()), std::move(k2.value())));
    }

    static constexpr std::size_t HEADER_BYTES = 4 + 1 + 1 + 8 + 8 + SALT_BYTES;
    static constexpr std::size_t OUTER_LEAD =
        CommittingAead::COMMIT_BYTES + XChaCha20Poly1305::NONCE_BYTES;
    static constexpr std::size_t LEAD =
        OUTER_LEAD + Aes256GcmSiv::NONCE_BYTES + XChaCha20Poly1305::NONCE_BYTES;
    static constexpr std::size_t TAIL =
        XChaCha20Poly1305::MAC_BYTES + Aes256GcmSiv::TAG_BYTES + XChaCha20Poly1305::MAC_BYTES;

    /// `lead` and the whole envelope in one allocation: the header, then the
    /// plaintext parts copied once into place and sealed layer by layer where
    /// they lie. The bytes are those the layer-by-layer cascade produces, and
    /// the buffer is wiped before it is dropped if any layer fails.
    [[nodiscard]] static Result<PublicBuffer>
    sealed(std::span<const uint8_t> lead,
           const std::array<uint8_t, SALT_BYTES>& salt, KdfParams params,
           std::span<const std::span<const uint8_t>> parts,
           std::span<const uint8_t> master,
           std::span<const uint8_t> aad) {
        std::size_t total = lead.size() + HEADER_BYTES + LEAD + TAIL;
        for (const auto& part : parts) {
            if (part.size() > SIZE_MAX - total)
                return Result<PublicBuffer>::err("MolecularVault: plaintext too large");
            total += part.size();
        }
        PublicBuffer out(total);
        if (!lead.empty()) std::memcpy(out.data(), lead.data(), lead.size());
        uint8_t* envelope = out.data() + lead.size();
        write_header(envelope, salt, params);
        uint8_t* at = envelope + HEADER_BYTES + LEAD;
        for (const auto& part : parts) {
            if (!part.empty()) std::memcpy(at, part.data(), part.size());
            at += part.size();
        }
        auto layered = seal_layers(out.span().subspan(lead.size() + HEADER_BYTES), master, aad);
        if (layered.is_err()) {
            sodium_memzero(out.data(), out.size());
            return Result<PublicBuffer>::err(layered.error().message);
        }
        return Result<PublicBuffer>::ok(std::move(out));
    }

    /// The cascade: XChaCha20-Poly1305 inside AES-256-GCM-SIV inside the
    /// key-committing AEAD. Each layer authenticates the same AAD, so tampering
    /// at any level fails closed, and independent keys mean a break of one
    /// cipher does not expose the plaintext. `inner` holds the plaintext at
    /// offset LEAD and room for every nonce and tag around it.
    [[nodiscard]] static Result<void>
    seal_layers(std::span<uint8_t> inner,
                std::span<const uint8_t> master,
                std::span<const uint8_t> aad) {
        auto keys = split_keys(master);
        if (keys.is_err()) return Result<void>::err(keys.error().message);
        const auto& [k1, k2] = keys.value();

        auto middle = inner.subspan(OUTER_LEAD, inner.size() - OUTER_LEAD - XChaCha20Poly1305::MAC_BYTES);
        auto core = middle.subspan(Aes256GcmSiv::NONCE_BYTES,
                                   middle.size() - Aes256GcmSiv::NONCE_BYTES - Aes256GcmSiv::TAG_BYTES);
        if (auto r = XChaCha20Poly1305::encrypt_in_place(core, k1.span(), aad); r.is_err()) return r;
        if (auto r = Aes256GcmSiv::encrypt_in_place(middle, k2.span(), aad); r.is_err()) return r;
        return CommittingAead::encrypt_in_place(inner, master, aad);
    }

    /// Opens the cascade in one copy of `inner`, peeling each layer in place
    /// once the layer around it has authenticated, then moves the plaintext
    /// to the front. A failed layer drops the copy, which wipes it.
    [[nodiscard]] static Result<SecureBuffer>
    open_with_master(std::span<const uint8_t> inner,
                     std::span<const uint8_t> master,
                     std::span<const uint8_t> aad) {
        auto keys = split_keys(master);
        if (keys.is_err()) return Result<SecureBuffer>::err(keys.error().message);
        const auto& [k1, k2] = keys.value();

        SecureBuffer box(inner.data(), inner.size());
        auto all = box.span();
        if (auto r = CommittingAead::decrypt_in_place(all, master, aad); r.is_err())
            return Result<SecureBuffer>::err(r.error().message);
        auto middle = all.subspan(OUTER_LEAD, all.size() - OUTER_LEAD - XChaCha20Poly1305::MAC_BYTES);
        if (auto r = Aes256GcmSiv::decrypt_in_place(middle, k2.span(), aad); r.is_err())
            return Result<SecureBuffer>::err(r.error().message);
        auto core = middle.subspan(Aes256GcmSiv::NONCE_BYTES,
                                   middle.size() - Aes256GcmSiv::NONCE_BYTES - Aes256GcmSiv::TAG_BYTES);
        if (auto r = XChaCha20Poly1305::decrypt_in_place(core, k1.span(), aad); r.is_err())
            return Result<SecureBuffer>::err(r.error().message);
        const std::size_t length = core.size() - XChaCha20Poly1305::NONCE_BYTES - XChaCha20Poly1305::MAC_BYTES;
        if (length > 0)
            std::memmove(box.data(), core.data() + XChaCha20Poly1305::NONCE_BYTES, length);
        box.resize(length);
        return Result<SecureBuffer>::ok(std::move(box));
    }

    // ── Framing ─────────────────────────────────────────────────────────────
    static void put_u64_le(uint8_t* p, uint64_t x) {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((x >> (8 * i)) & 0xff);
    }
    static uint64_t get_u64_le(const uint8_t* p) {
        uint64_t x = 0;
        for (int i = 0; i < 8; ++i) x |= static_cast<uint64_t>(p[i]) << (8 * i);
        return x;
    }

    static void write_header(uint8_t* out, const std::array<uint8_t, SALT_BYTES>& salt, KdfParams params) {
        std::memcpy(out, MAGIC.data(), MAGIC.size());
        out[4] = VERSION;
        out[5] = 0;
        put_u64_le(out + 6, params.ops);
        put_u64_le(out + 14, static_cast<uint64_t>(params.mem));
        std::memcpy(out + 22, salt.data(), SALT_BYTES);
    }

    [[nodiscard]] static Result<void>
    unframe(std::span<const uint8_t> env,
            std::array<uint8_t, SALT_BYTES>& salt,
            KdfParams& params, std::span<const uint8_t>& inner) {
        constexpr std::size_t HDR = HEADER_BYTES;
        if (env.size() < HDR)
            return Result<void>::err("MolecularVault: envelope too short");
        if (std::memcmp(env.data(), MAGIC.data(), MAGIC.size()) != 0)
            return Result<void>::err("MolecularVault: bad magic");
        if (env[4] != VERSION)
            return Result<void>::err("MolecularVault: unsupported version");
        if (env[5] != 0)
            return Result<void>::err("MolecularVault: unsupported mode");
        const uint64_t mem = get_u64_le(env.data() + 14);
        if (mem > static_cast<uint64_t>(SIZE_MAX))
            return Result<void>::err("MolecularVault: kdf params outside policy");
        if (mem % MEM_GRANULE != 0)
            return Result<void>::err("MolecularVault: kdf memory must be a multiple of 1024 bytes");
        params.ops = get_u64_le(env.data() + 6);
        params.mem = static_cast<std::size_t>(mem);
        std::memcpy(salt.data(), env.data() + 22, SALT_BYTES);
        inner = env.subspan(HDR);
        return Result<void>::ok();
    }
};

} // namespace crypto

#endif // CIPHERBIRD_HAS_OPENSSL
