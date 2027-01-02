/**
 * CipherBird C FFI Bridge
 *
 * Flat C API wrapping the C++20 header-only cipherbird.
 * Designed for consumption by Go (cgo), Flutter/Dart (dart:ffi),
 * Python (ctypes/cffi), Rust, and any language with C FFI support.
 *
 * Ownership:
 *   - Inputs are borrowed: the library reads them during the call and keeps
 *     no pointer to them afterwards, and never frees them.
 *   - Everything the library returns belongs to the caller and is released
 *     with the library's own function, never with free():
 *       CryptoBuffer                  cipherbird_buffer_free (wipes it first)
 *       a struct of buffers/strings   its cipherbird_*_free, which frees
 *                                     every member
 *       a handle                      its cipherbird_*_free
 *   - Every free function accepts NULL. The struct and buffer frees also
 *     reset what they freed, so freeing the same struct twice is harmless.
 *   - cipherbird_version(), cipherbird_last_error() and
 *     cipherbird_status_name() return strings the caller must not free.
 *   - Output buffers the caller passes in (the *_into and token functions)
 *     stay the caller's.
 *
 * Errors (ABI v4, see docs/ABI_V4.md):
 *   - Every function that can fail returns a CryptoStatus: CIPHERBIRD_OK, or
 *     a CIPHERBIRD_E_* code. Results go to out-parameters, which must not be
 *     NULL; on failure they are zeroed, so freeing them is always safe.
 *   - Checks (*_verify, secure_equal, ...) return CIPHERBIRD_OK when the
 *     check holds and CIPHERBIRD_E_VERIFY when it does not.
 *   - cipherbird_last_error() describes the last failure on this thread.
 *   - Functions that cannot fail (versions, capability queries, size
 *     calculators, handle counters, frees) return their value directly.
 *
 * Thread safety:
 *   - All functions are safe to call from multiple threads after cipherbird_init().
 *     cipherbird_init() also does libcrypto's first-use work once (outside the
 *     fips profile), and every call that reaches libcrypto (P-256, AES-GCM,
 *     GCM-SIV, SHA-3, HPKE, X-Wing and the post-quantum KEMs and signatures)
 *     does it itself, so they are safe from many threads even before it, with
 *     signals arriving. See docs/P256.md, "Threads".
 *   - Handle objects (vault, entropy) are NOT thread-safe, use one per thread.
 */

#ifndef CIPHERBIRD_C_H
#define CIPHERBIRD_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* On Windows a program linking the static archive (libcipherbird_c.a)
 * defines CIPHERBIRD_STATIC, so the functions are declared without dllimport;
 * one using cipherbird.dll defines nothing. */
#ifdef _WIN32
#  if defined(CIPHERBIRD_BUILD_SHARED)
#    define CRYPTO_API __declspec(dllexport)
#  elif defined(CIPHERBIRD_STATIC)
#    define CRYPTO_API
#  else
#    define CRYPTO_API __declspec(dllimport)
#  endif
#else
#  define CRYPTO_API __attribute__((visibility("default")))
#endif

/* Core types */

/** Heap-allocated byte buffer returned by library functions. A successful
 *  result always has non-NULL data, even when len is 0; a failed call leaves
 *  the buffer zeroed. Release it with cipherbird_buffer_free(), which wipes it.
 *  Arguments: a NULL pointer is accepted only with a length of 0; with any
 *  other length the call fails with an "invalid argument" error. A failed
 *  allocation is reported as "out of memory". */
typedef struct {
    uint8_t* data;   /**< Pointer to bytes (malloc'd); NULL only in a zeroed buffer. */
    size_t   len;    /**< Byte count. */
} CryptoBuffer;

/** The outcome of a call: CIPHERBIRD_OK or one CIPHERBIRD_E_* code. */
typedef int32_t CryptoStatus;

#define CIPHERBIRD_OK            0  /**< Success; every out-parameter is set. */
#define CIPHERBIRD_E_ARGUMENT    1  /**< A NULL, size, range, selector or name argument is wrong. */
#define CIPHERBIRD_E_VERIFY      2  /**< A check did not hold: bad signature, MAC, tag, key, passphrase or token. */
#define CIPHERBIRD_E_FORMAT      3  /**< Input is malformed: magic, version, length or encoding. */
#define CIPHERBIRD_E_UNAVAILABLE 4  /**< Not in this build profile, or the platform lacks it. */
#define CIPHERBIRD_E_NOMEM       5  /**< An allocation failed. */
#define CIPHERBIRD_E_BUFFER      6  /**< A caller buffer is too small; the required size is in *out_len. */
#define CIPHERBIRD_E_STATE       7  /**< A handle is in the wrong state, or the engine is not initialized. */
#define CIPHERBIRD_E_IO          8  /**< A file could not be read or written. */
#define CIPHERBIRD_E_LIMIT       9  /**< A size, counter or capacity limit was exceeded. */
#define CIPHERBIRD_E_FAILED      10 /**< The operation failed for another reason; see the message. */
#define CIPHERBIRD_E_INTERNAL    11 /**< An unexpected internal error. */

/** Opaque handle types. Each one points to an incomplete struct of its own,
 *  so a C or C++ compiler rejects a handle passed to a function of another
 *  family. A handle is pointer-sized and passed by value; NULL is never a
 *  valid handle. Each family has a *_free function, which accepts NULL. */
typedef struct cipherbird_vault_s* CryptoVaultHandle;
typedef struct cipherbird_entropy_s* CryptoEntropyHandle;
typedef struct cipherbird_stream_enc_s* CryptoStreamEncHandle;
typedef struct cipherbird_stream_dec_s* CryptoStreamDecHandle;
typedef struct cipherbird_keyring_s* CryptoKeyringHandle;
typedef struct cipherbird_drbg_s* CryptoDrbgHandle;     /**< HMAC-DRBG (SP 800-90A) accumulator */
typedef struct cipherbird_fortuna_s* CryptoFortunaHandle;  /**< Fortuna-style entropy pool */
typedef struct cipherbird_live_entropy_s* CryptoLiveEntropyHandle; /**< continuous source fed by a live stream */
typedef struct cipherbird_blake3_hasher_s* CryptoBlake3Handle;   /**< Incremental BLAKE3 hasher */
typedef struct cipherbird_noise_s* CryptoNoiseHandle;    /**< Noise XX handshake / transport state */

/** Key pair (two buffers). */
typedef struct {
    CryptoBuffer public_key;
    CryptoBuffer secret_key;
} CryptoKeyPair;

/** Asymmetric key bundle (Box + Sign). */
typedef struct {
    CryptoBuffer box_public;   /**< X25519 public key  (32 B) */
    CryptoBuffer box_secret;   /**< X25519 secret key  (32 B) */
    CryptoBuffer sign_public;  /**< Ed25519 public key (32 B) */
    CryptoBuffer sign_secret;  /**< Ed25519 secret key (64 B) */
} CryptoAsymBundle;

/** Encrypted packet (serialisable vault output). */
typedef struct {
    CryptoBuffer ciphertext;  /**< nonce + encrypted + MAC */
    CryptoBuffer signature;   /**< Ed25519 signature (64 B) */
    CryptoBuffer kdf_salt;    /**< Argon2id salt (16 B) */
} CryptoPacket;

/** Derived keys from media entropy. */
typedef struct {
    CryptoBuffer symmetric_key;     /**< 32 B, XChaCha20/AES-256 */
    CryptoBuffer vault_master_key;  /**< 32 B, SecureVault master */
    CryptoBuffer signing_seed;      /**< 32 B, Ed25519 seed */
    CryptoBuffer box_seed;          /**< 32 B, X25519 seed */
    CryptoBuffer stream_key;        /**< 32 B, SecretStream */
    CryptoBuffer raw_entropy;       /**< 64 B, raw mixed entropy */
} CryptoDerivedKeys;

/** Media entropy info. */
typedef struct {
    char*    path;           /**< Source file path (heap-allocated) */
    uint64_t file_size;      /**< Bytes */
    uint64_t chunks_read;    /**< Number of read passes */
    double   entropy_bits;   /**< Conservative estimate */
} CryptoEntropyInfo;

/* Memory management: MUST call these to avoid leaks */

/** Free a CryptoBuffer (securely zeroises before freeing). */
CRYPTO_API void cipherbird_buffer_free(CryptoBuffer* buf);

/** The message of the last failure on the calling thread, or "" after a
 *  success. Valid until the next CipherBird call on this thread; never
 *  NULL, never secret, and not a stable interface: branch on the status. */
CRYPTO_API const char* cipherbird_last_error(void);

/** The name of a status code, such as "CIPHERBIRD_E_VERIFY"; a static
 *  string, "CIPHERBIRD_E_UNKNOWN" for a code this engine does not define. */
CRYPTO_API const char* cipherbird_status_name(CryptoStatus status);

/** Free a CryptoKeyPair. */
CRYPTO_API void cipherbird_keypair_free(CryptoKeyPair* kp);

/** Free a CryptoAsymBundle. */
CRYPTO_API void cipherbird_bundle_free(CryptoAsymBundle* b);

/** Free a CryptoPacket. */
CRYPTO_API void cipherbird_packet_free(CryptoPacket* p);

/** Free a CryptoDerivedKeys. */
CRYPTO_API void cipherbird_derived_keys_free(CryptoDerivedKeys* dk);

/** Free a CryptoEntropyInfo. */
CRYPTO_API void cipherbird_entropy_info_free(CryptoEntropyInfo* info);

/* Initialisation & utilities */

/** Initialise libsodium. Call once at program start. */
CRYPTO_API CryptoStatus cipherbird_init(void);

/** Generate n cryptographically secure random bytes. */
CRYPTO_API CryptoStatus cipherbird_random_bytes(size_t n, CryptoBuffer* out);

/** 1 when this build and platform can measure physical noise for
 *  cipherbird_true_random_bytes, 0 when they cannot (the web, and the fips
 *  profile). */
CRYPTO_API int cipherbird_true_random_available(void);

/** Generate n bytes (1 to 65536) from physical noise measured during the
 *  call: processor timing, assessed with SP 800-90B health tests, extracted
 *  with a Toeplitz matrix and mixed with the system generator, so the
 *  result is never weaker than cipherbird_random_bytes (docs/TRUE_RANDOM.md).
 *  It takes about 2 ms plus 1 ms per 32 bytes and keeps a second core busy
 *  meanwhile: use it for keys and seeds. CIPHERBIRD_E_UNAVAILABLE where the
 *  platform has no usable counter; CIPHERBIRD_E_FAILED, with nothing
 *  returned, when the noise does not pass its tests. */
CRYPTO_API CryptoStatus cipherbird_true_random_bytes(size_t n, CryptoBuffer* out);

/** Constant-time comparison: CIPHERBIRD_OK if equal, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_secure_equal(const uint8_t* a, size_t a_len,
                                       const uint8_t* b, size_t b_len);

/* Hashing */

/** BLAKE2b-512 hash. key/key_len may be NULL/0 for unkeyed. */
CRYPTO_API CryptoStatus cipherbird_blake2b(const uint8_t* msg, size_t msg_len,
                                                 const uint8_t* key, size_t key_len,
                                                 CryptoBuffer* out);

/** BLAKE2b with a caller-chosen output length, computed natively at that
 *  length (BLAKE2b's output length is a parameter, so this differs from a
 *  truncated cipherbird_blake2b), for keyed digests and PASERK identifiers.
 *  For PASETO tokens use cipherbird_paseto_v4_local_encrypt and _decrypt.
 *  out_len: 1 to 64. key_len: 0 (unkeyed, key may be NULL) or 16 to 64.
 *  msg may be NULL only when msg_len is 0. Any other length, or a NULL
 *  pointer with a non-zero length, is CIPHERBIRD_E_ARGUMENT with no buffer.
 *  On success *out holds exactly out_len bytes, malloc'd by the library and
 *  written in place (no intermediate copy, no page locking); the caller owns
 *  it and must release it with cipherbird_buffer_free(), which wipes it. */
CRYPTO_API CryptoStatus cipherbird_blake2b_keyed(const uint8_t* msg, size_t msg_len,
                                                       const uint8_t* key, size_t key_len,
                                                       size_t out_len,
                                                       CryptoBuffer* out);

/** SHA-256 hash. */
CRYPTO_API CryptoStatus cipherbird_sha256(const uint8_t* msg, size_t msg_len, CryptoBuffer* out);

/** SHA-512 hash. */
CRYPTO_API CryptoStatus cipherbird_sha512(const uint8_t* msg, size_t msg_len, CryptoBuffer* out);

/** HMAC-SHA512. */
CRYPTO_API CryptoStatus cipherbird_hmac_sha512(const uint8_t* msg, size_t msg_len,
                                                     const uint8_t* key, size_t key_len,
                                                     CryptoBuffer* out);

/** HMAC-SHA512 verify: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_hmac_sha512_verify(const uint8_t* msg, size_t msg_len,
                                             const uint8_t* mac, size_t mac_len,
                                             const uint8_t* key, size_t key_len);

/* Argon2id */
/** Hash a password to PHC string format (e.g. "$argon2id$v=19$..."). */
CRYPTO_API CryptoStatus cipherbird_argon2id_hash_str(const char* password,
                                                           uint64_t ops, size_t mem,
                                                           CryptoBuffer* out);

/** Verify password against PHC string: CIPHERBIRD_OK if correct,
 *  CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_argon2id_verify_str(const char* password, const char* phc_str);

/** Derive a key from password + salt. */
CRYPTO_API CryptoStatus cipherbird_argon2id_derive(const char* password,
                                                         const uint8_t* salt, size_t salt_len,
                                                         size_t key_len, uint64_t ops, size_t mem,
                                                         CryptoBuffer* out);

/* Symmetric encryption */

/** Generate a 32-byte random key. */
CRYPTO_API CryptoStatus cipherbird_sym_keygen(CryptoBuffer* out);

/** XChaCha20-Poly1305 encrypt. Output: [nonce(24) | ciphertext | MAC(16)]. */
CRYPTO_API CryptoStatus cipherbird_xchacha20_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** XChaCha20-Poly1305 decrypt. Input must include nonce prefix. */
CRYPTO_API CryptoStatus cipherbird_xchacha20_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/* PASETO v4.local, natively. Every failure that depends on a token's
 * content (header, encoding, footer, length, tag) is CIPHERBIRD_E_VERIFY with
 * no further detail, so a rejected token reveals nothing about which check
 * failed. An out_cap below the required size is CIPHERBIRD_E_BUFFER with the
 * required size in *out_len; on every other failure *out_len is 0. */
#define CIPHERBIRD_PASETO_V4_LOCAL_KEY_BYTES 32
#define CIPHERBIRD_PASETO_V4_MAX_INPUT_BYTES ((size_t)1 << 26)

/** Exact length of the v4.local token cipherbird_paseto_v4_local_encrypt
 *  writes for a msg_len-byte message and a footer_len-byte footer, or 0 when
 *  either exceeds CIPHERBIRD_PASETO_V4_MAX_INPUT_BYTES. */
CRYPTO_API size_t cipherbird_paseto_v4_local_encrypt_len(size_t msg_len, size_t footer_len);

/** Output capacity cipherbird_paseto_v4_local_decrypt requires for a token of
 *  token_len bytes. It depends only on the length (about 3/4 of it) and is 0
 *  for a length no valid token has; decrypt then reports the token invalid. */
CRYPTO_API size_t cipherbird_paseto_v4_local_decrypt_cap(size_t token_len);

/** PASETO v4.local encrypt (PASETO v4 specification): a fresh 32-byte nonce
 *  from libsodium's CSPRNG, Ek and n2 from 56-byte keyed BLAKE2b, Ak from
 *  32-byte keyed BLAKE2b, XChaCha20, and a 32-byte keyed BLAKE2b tag over
 *  PAE("v4.local.", n, c, footer, implicit). Writes the token text (ASCII,
 *  not NUL-terminated) to out and its length to *out_len.
 *  key_len must be 32. msg, footer and implicit may be NULL only with a zero
 *  length and may each be up to CIPHERBIRD_PASETO_V4_MAX_INPUT_BYTES. out_cap
 *  must be at least cipherbird_paseto_v4_local_encrypt_len(msg_len,
 *  footer_len) and out must overlap no input. An empty footer is omitted
 *  from the token; implicit is authenticated but never stored.
 *  Returns CIPHERBIRD_OK, CIPHERBIRD_E_ARGUMENT, CIPHERBIRD_E_BUFFER or
 *  CIPHERBIRD_E_INTERNAL. Allocates nothing; derived keys are on the stack and wiped before return. */
CRYPTO_API CryptoStatus cipherbird_paseto_v4_local_encrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len);

/** PASETO v4.local decrypt. Checks the "v4.local." header, decodes the body
 *  and footer as canonical unpadded base64url only, requires the token's
 *  footer to equal expected_footer exactly (an empty expected_footer means
 *  the token must carry none), verifies the tag in constant time and only
 *  then decrypts. Writes the message to out and its length to *out_len.
 *  key_len must be 32. token, expected_footer and implicit may be NULL only
 *  with a zero length; out may be NULL only when out_cap is 0. out_cap must
 *  be at least cipherbird_paseto_v4_local_decrypt_cap(token_len) and out must
 *  overlap no input.
 *  Returns CIPHERBIRD_OK; CIPHERBIRD_E_VERIFY for every failure that depends
 *  on the token; CIPHERBIRD_E_ARGUMENT for a caller error that does not (key
 *  length, pointers, oversize expected_footer or implicit);
 *  CIPHERBIRD_E_BUFFER; or CIPHERBIRD_E_INTERNAL. On any failure the first
 *  decrypt_cap bytes of out are zero.
 *  Allocates nothing; derived keys are on the stack and wiped. */
CRYPTO_API CryptoStatus cipherbird_paseto_v4_local_decrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len);

#ifdef CIPHERBIRD_PASETO_TEST_NONCE
/** Test builds only (CMake option CIPHERBIRD_PASETO_TEST_NONCE, refused in
 *  the bank and fips profiles): cipherbird_paseto_v4_local_encrypt with a
 *  caller-chosen 32-byte nonce, for the official test vectors. Reusing a
 *  nonce under one key reuses the keystream. */
CRYPTO_API CryptoStatus cipherbird_paseto_v4_local_encrypt_with_nonce_for_testing(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len,
    const uint8_t* nonce, size_t nonce_len);
#endif

/** cipherbird_blake2b_keyed written straight into out (out_len bytes, 1 to
 *  64) with the same argument rules, so a short keyed digest costs one call
 *  and no allocation. Returns CIPHERBIRD_OK, CIPHERBIRD_E_ARGUMENT (a bad
 *  length or a NULL pointer with a non-zero length) or
 *  CIPHERBIRD_E_INTERNAL; out is zeroed on failure. */
CRYPTO_API CryptoStatus cipherbird_blake2b_keyed_into(uint8_t* out, size_t out_len,
                                            const uint8_t* msg, size_t msg_len,
                                            const uint8_t* key, size_t key_len);

/* cb1: CipherBird tokens, version 1. The PASETO v4 token shape carried by
 * this library's primitives: cb1.local is v4.local with BLAKE3 in place of
 * BLAKE2b (Ek || n2 and Ak from keyed BLAKE3 over "cb1-encryption-key" || n
 * and "cb1-auth-key" || n, XChaCha20, a keyed BLAKE3 tag over
 * PAE("cb1.local.", n, c, f, i)); cb1.public is v4.public with the
 * Ed25519 + ML-DSA-65 hybrid signature (cipherbird_hybrid_sig_keygen) over
 * PAE("cb1.public.", m, f, i) in place of Ed25519. The functions take and
 * return exactly what the v4.local ones do, with the same statuses, and are
 * library-native: they exist in every profile and report
 * CIPHERBIRD_E_UNAVAILABLE outside the full one. A cb1 token is rejected by
 * every PASETO parser by its header and these functions reject PASETO tokens
 * the same way. */
#define CIPHERBIRD_CB1_LOCAL_KEY_BYTES 32
#define CIPHERBIRD_CB1_PUBLIC_KEY_BYTES 1984
#define CIPHERBIRD_CB1_SECRET_KEY_BYTES 4096
#define CIPHERBIRD_CB1_SIGNATURE_BYTES 3373
#define CIPHERBIRD_CB1_MAX_INPUT_BYTES ((size_t)1 << 26)

/** Exact length of the cb1.local token for a msg_len-byte message and a
 *  footer_len-byte footer, or 0 when either exceeds the maximum. */
CRYPTO_API size_t cipherbird_cb1_local_encrypt_len(size_t msg_len, size_t footer_len);

/** Output capacity cipherbird_cb1_local_decrypt requires for a token of
 *  token_len bytes; 0 for a length no valid token has. */
CRYPTO_API size_t cipherbird_cb1_local_decrypt_cap(size_t token_len);

/** cb1.local encrypt; the contract of cipherbird_paseto_v4_local_encrypt. */
CRYPTO_API CryptoStatus cipherbird_cb1_local_encrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len);

/** cb1.local decrypt; the contract of cipherbird_paseto_v4_local_decrypt:
 *  header, canonical base64url, footer and tag (in constant time) are all
 *  checked before anything is decrypted, every token-dependent failure is
 *  CIPHERBIRD_E_VERIFY, and the output region is zero on failure. */
CRYPTO_API CryptoStatus cipherbird_cb1_local_decrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len);

/** Exact length of the cb1.public token for a msg_len-byte message and a
 *  footer_len-byte footer, or 0 when either exceeds the maximum. */
CRYPTO_API size_t cipherbird_cb1_public_sign_len(size_t msg_len, size_t footer_len);

/** Output capacity cipherbird_cb1_public_verify requires for a token of
 *  token_len bytes; 0 for a length no valid token has. */
CRYPTO_API size_t cipherbird_cb1_public_verify_cap(size_t token_len);

/** cb1.public sign with a 4096-byte hybrid secret key. Writes the token
 *  text to out; out_cap must be at least cipherbird_cb1_public_sign_len.
 *  The footer is appended in clear and signed; implicit is signed but never
 *  stored. Returns CIPHERBIRD_OK, CIPHERBIRD_E_ARGUMENT, CIPHERBIRD_E_BUFFER,
 *  CIPHERBIRD_E_UNAVAILABLE or CIPHERBIRD_E_INTERNAL. */
CRYPTO_API CryptoStatus cipherbird_cb1_public_sign(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* secret_key, size_t sk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len);

/** cb1.public verify with a 1984-byte hybrid public key. Checks the header,
 *  the encoding and the footer, then both signature halves over
 *  PAE("cb1.public.", m, expected_footer, implicit), and writes the message
 *  to out only when everything verifies. Every token-dependent failure is
 *  CIPHERBIRD_E_VERIFY; the output region is zero on failure. */
CRYPTO_API CryptoStatus cipherbird_cb1_public_verify(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* public_key, size_t pk_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len);

#ifdef CIPHERBIRD_PASETO_TEST_NONCE
/** Test builds only: cipherbird_cb1_local_encrypt with a caller-chosen
 *  32-byte nonce, for the pinned vectors. */
CRYPTO_API CryptoStatus cipherbird_cb1_local_encrypt_with_nonce_for_testing(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len,
    const uint8_t* nonce, size_t nonce_len);
#endif

/* Tokens: one API for every format (docs/TOKEN_API.md). A format is named
 * by its token header without the trailing dot ("v4.local", "cb1.local",
 * "cb1.public"); a ".local" format encrypts and decrypts under a shared key,
 * a ".public" format signs with the secret half of a pair and verifies with
 * the public half. These functions exist in every profile; a format that is
 * not in the profile is listed as unavailable and its calls report
 * CIPHERBIRD_E_UNAVAILABLE; a name no engine knows is CIPHERBIRD_E_ARGUMENT.
 * The per-format functions above are the same calls with the format fixed.
 * Statuses follow the PASETO functions: every token-dependent failure is
 * CIPHERBIRD_E_VERIFY, and a small out_cap is CIPHERBIRD_E_BUFFER with the
 * required size in *out_len. */

/** The format table as a JSON array, one object per format with "format",
 *  "purpose" ("local" or "public"), "standard" ("PASETO v4" or
 *  "library-native"), "key_bytes", "public_key_bytes", "secret_key_bytes",
 *  "signature_bytes", "max_input_bytes" and "available". Writes the text
 *  (not NUL-terminated) to out and its length to *out_len; when out_cap is
 *  smaller (0 to ask) it returns CIPHERBIRD_E_BUFFER with the length in
 *  *out_len. */
CRYPTO_API CryptoStatus cipherbird_token_formats(char* out, size_t out_cap, size_t* out_len);

/** Exact token length the format produces for a payload_len-byte payload
 *  and a footer_len-byte footer, in *out_len. CIPHERBIRD_E_ARGUMENT for an
 *  unknown format, CIPHERBIRD_E_UNAVAILABLE for one outside this profile,
 *  CIPHERBIRD_E_LIMIT for a length over the format's maximum. format is
 *  NUL-terminated ASCII. */
CRYPTO_API CryptoStatus cipherbird_token_issue_len(const char* format, size_t payload_len, size_t footer_len, size_t* out_len);

/** Output capacity cipherbird_token_accept requires for a token of token_len
 *  bytes, in *out_cap; 0 for a length no valid token of that format has.
 *  Unknown and unavailable formats fail as in cipherbird_token_issue_len. */
CRYPTO_API CryptoStatus cipherbird_token_accept_cap(const char* format, size_t token_len, size_t* out_cap);

/** A fresh key for the format: a local format writes key_bytes of CSPRNG
 *  output to secret and sets *pub_len to 0 (pub may be NULL with pub_cap 0,
 *  pub_len may be NULL); a public format writes the secret half to secret
 *  and the public half to pub. Capacities come from the table. A capacity
 *  below the key size is CIPHERBIRD_E_BUFFER; both lengths are 0 on any
 *  other failure. */
CRYPTO_API CryptoStatus cipherbird_token_keygen(const char* format,
                                      uint8_t* secret, size_t secret_cap, size_t* secret_len,
                                      uint8_t* pub, size_t pub_cap, size_t* pub_len);

/** Issues a token: encrypts payload (local; key is the shared key) or signs
 *  it (public; key is the secret half). Writes the token text (ASCII, not
 *  NUL-terminated) to out and its length to *out_len. The argument rules are
 *  those of cipherbird_paseto_v4_local_encrypt: NULL only with a zero length,
 *  inputs up to the format's maximum, out_cap at least
 *  cipherbird_token_issue_len, out overlapping no input, an empty footer
 *  omitted, implicit authenticated but never stored. */
CRYPTO_API CryptoStatus cipherbird_token_issue(const char* format,
                                     uint8_t* out, size_t out_cap, size_t* out_len,
                                     const uint8_t* key, size_t key_len,
                                     const uint8_t* payload, size_t payload_len,
                                     const uint8_t* footer, size_t footer_len,
                                     const uint8_t* implicit, size_t implicit_len);

/** Accepts a token: decrypts it (local) or verifies it (public; key is the
 *  public half) and writes the payload to out. The token's header must be
 *  the named format; any other header is invalid, decided before the key is
 *  used, so the header inside a token never chooses the algorithm. Every
 *  token-dependent failure (header, base64url, length, tag or signature,
 *  footer) is CIPHERBIRD_E_VERIFY with no further detail; on any failure out
 *  holds no plaintext. */
CRYPTO_API CryptoStatus cipherbird_token_accept(const char* format,
                                      uint8_t* out, size_t out_cap, size_t* out_len,
                                      const uint8_t* token, size_t token_len,
                                      const uint8_t* key, size_t key_len,
                                      const uint8_t* expected_footer, size_t expected_footer_len,
                                      const uint8_t* implicit, size_t implicit_len);

/** The header of token as a format name ("cb1.local"), UNVERIFIED: writes it
 *  (not NUL-terminated) to out and its length to *out_len, or returns
 *  CIPHERBIRD_E_FORMAT when the text does not start with
 *  <version>.<local|public>. The name
 *  need not be a format this engine knows; nothing it says is trusted until
 *  cipherbird_token_accept succeeds with that format. */
CRYPTO_API CryptoStatus cipherbird_token_peek_format(const uint8_t* token, size_t token_len,
                                              char* out, size_t out_cap,
                                              size_t* out_len);

/** The decoded footer of token, UNVERIFIED, for choosing a key by its id.
 *  Writes the bytes to out and the length to *out_len (0 when the token has
 *  no footer). CIPHERBIRD_E_FORMAT when the text has no header of the known
 *  shape or the footer is not base64url; CIPHERBIRD_E_BUFFER when out is too
 *  small (about 3/4 of the footer text). The footer accept
 *  compares is the caller's expected_footer, never the one read here. */
CRYPTO_API CryptoStatus cipherbird_token_peek_footer(const uint8_t* token, size_t token_len,
                                           uint8_t* out, size_t out_cap, size_t* out_len);

/** Committing AEAD (UtC) encrypt. Output: [commitment(32) | nonce | ct | MAC].
 *  Commits to (key, AAD), closes the partitioning-oracle / non-committal gap. */
CRYPTO_API CryptoStatus cipherbird_committing_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Committing AEAD (UtC) decrypt. Fails closed on commitment OR auth mismatch. */
CRYPTO_API CryptoStatus cipherbird_committing_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/* MolecularVault: max-assurance layered encryption
 * Cascade of XChaCha20-Poly1305 over AES-256-GCM-SIV under a key-committing outer
 * layer, keyed by Argon2id(passphrase) or a caller-supplied 32-byte master.
 * Requires OpenSSL for the GCM-SIV layer. Self-describing versioned envelope. */

/** Seal under a passphrase. ops/mem are Argon2id work factors; pass 0,0 for the
 *  SENSITIVE preset. Higher mem (e.g. 1<<30 = 1 GiB) makes guessing far costlier. */
CRYPTO_API CryptoStatus cipherbird_molecular_seal(
    const uint8_t* plaintext, size_t pt_len,
    const char* passphrase,
    const uint8_t* aad, size_t aad_len,
    uint64_t ops, size_t mem,
    CryptoBuffer* out);

/** Open a passphrase-sealed envelope. AAD must match exactly; fails closed. */
CRYPTO_API CryptoStatus cipherbird_molecular_open(
    const uint8_t* envelope, size_t env_len,
    const char* passphrase,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Seal under a 32-byte full-entropy master key (e.g. from the hybrid KEM). */
CRYPTO_API CryptoStatus cipherbird_molecular_seal_with_key(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* master_key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Open a raw-key-sealed envelope. */
CRYPTO_API CryptoStatus cipherbird_molecular_open_with_key(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* master_key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/* Suite: one-call advanced combinations
 * High-level facade composing hybrid KEM, hybrid signatures, MolecularVault,
 * media entropy, keyring, Shamir and Keccak into single calls. Every seal is
 * authenticated and fails closed; PQ envelopes are self-describing (they carry
 * the KEM ciphertext). Requires OpenSSL + PQ; without them these return an
 * error (ABI-stable). */

/** Post-quantum message: encapsulate to the recipient's hybrid KEM public key,
 *  then MolecularVault-seal under the shared secret. Envelope carries the KEM ct. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_pq(
    const uint8_t* pt, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t kem_pub_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
/** Same, but with the X25519+sntrup761 hybrid KEM (a different lattice family).
 *  open_pq below auto-detects which KEM from the envelope's suite id. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_pq_sntrup(
    const uint8_t* pt, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t kem_pub_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_pq(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_kem_secret, size_t kem_sec_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Signed + PQ-sealed (flagship): PQ confidentiality + hybrid-signature
 *  authenticity. open_* returns plaintext ONLY if the signature verifies. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_signed_pq(
    const uint8_t* pt, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t kem_pub_len,
    const uint8_t* signer_sig_secret, size_t sig_sec_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
/** Same, but with the X25519+sntrup761 hybrid KEM. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_signed_pq_sntrup(
    const uint8_t* pt, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t kem_pub_len,
    const uint8_t* signer_sig_secret, size_t sig_sec_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_signed_pq(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_kem_secret, size_t kem_sec_len,
    const uint8_t* signer_sig_public, size_t sig_pub_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** File-as-key: deterministic media entropy from `path` derives the master. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_with_file(
    const uint8_t* pt, size_t pt_len, const char* path,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_with_file(
    const uint8_t* envelope, size_t env_len, const char* path,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** File-as-key with the key media held in memory: the same bytes as a file
 *  give the same master. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_with_media(
    const uint8_t* pt, size_t pt_len, const uint8_t* key_media, size_t media_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_with_media(
    const uint8_t* envelope, size_t env_len, const uint8_t* key_media, size_t media_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Keyring-guarded: a Keyring slot unlock provides the MolecularVault master. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_with_keyring_device(
    const uint8_t* pt, size_t pt_len, CryptoKeyringHandle kr,
    const uint8_t* factor_key, size_t factor_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_with_keyring_device(
    const uint8_t* envelope, size_t env_len, CryptoKeyringHandle kr,
    const uint8_t* factor_key, size_t factor_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_seal_with_keyring_passphrase(
    const uint8_t* pt, size_t pt_len, CryptoKeyringHandle kr,
    const char* passphrase, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_with_keyring_passphrase(
    const uint8_t* envelope, size_t env_len, CryptoKeyringHandle kr,
    const char* passphrase, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Threshold (k-of-n): seal under a fresh master, split it into `n` Shamir
 *  shares of which any `k` reconstruct. Returns the envelope; `out_shares`
 *  receives the `n` shares concatenated, each framed [index(1)|ylen(4 LE)|y].
 *  To open, concatenate any >= k of those share records and pass them below.
 *  Free `out_shares` with cipherbird_buffer_free. */
CRYPTO_API CryptoStatus cipherbird_suite_seal_threshold(
    const uint8_t* pt, size_t pt_len, uint8_t n, uint8_t k,
    const uint8_t* aad, size_t aad_len, CryptoBuffer* out_shares,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite_open_threshold(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* shares, size_t shares_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** EVM address (20 bytes) from a 65-byte uncompressed secp256k1 public key. */
CRYPTO_API CryptoStatus cipherbird_suite_evm_address(
    const uint8_t* public_key, size_t pk_len,
    CryptoBuffer* out);

/* Flagship / Fortress: state-of-the-art sealed messaging
 *   Two tiers of one construction: encapsulate, then sign-then-encrypt inside a
 *   key-committing cascade, RECIPIENT-BOUND, auth-first. tier: 0 = Flagship
 *   (X25519+sntrup761 KEM, Ed25519+ML-DSA-65 sig); 1 = Fortress (+ML-KEM-768
 *   triple KEM, +SLH-DSA triple sig). Requires OpenSSL + PQ. */

/** Opaque streaming handles. Free with the matching *_free. */
typedef struct cipherbird_sealed_sealer_s* CryptoSealedSealer;
typedef struct cipherbird_sealed_opener_s* CryptoSealedOpener;

/** Public envelope metadata (no secrets). ok is 1 on success; an
 *  unrecognizable envelope is CIPHERBIRD_E_FORMAT. */
typedef struct {
    uint8_t ok;
    uint8_t version;
    uint8_t suite;          /**< 0x01 Flagship, 0x02 Fortress */
    uint8_t streaming;      /**< 1 = stream preamble, 0 = one-shot */
    uint8_t fingerprint[16];/**< BLAKE2b-128 of the recipient public key */
    size_t  kem_ciphertext_len;
} CryptoSealedInfo;

/** Tier selectors for every tier argument below; any other value selects
 *  Flagship. CryptoSealedInfo.suite reports the tier of an envelope with the
 *  CIPHERBIRD_SEALED_SUITE_* values instead. */
#define CIPHERBIRD_SEALED_FLAGSHIP 0
#define CIPHERBIRD_SEALED_FORTRESS 1
#define CIPHERBIRD_SEALED_SUITE_FLAGSHIP 0x01
#define CIPHERBIRD_SEALED_SUITE_FORTRESS 0x02

/** Create a recipient (KEM) / sender (signature) keypair for the given tier. */
CRYPTO_API CryptoStatus cipherbird_sealed_generate_recipient(int tier, CryptoKeyPair* out);
CRYPTO_API CryptoStatus cipherbird_sealed_generate_sender(int tier, CryptoKeyPair* out);

/** One-shot seal (sign-then-encrypt, recipient-bound). purpose may be NULL. */
CRYPTO_API CryptoStatus cipherbird_sealed_seal(
    int tier, const uint8_t* pt, size_t pt_len,
    const uint8_t* recipient_public, size_t rpub_len,
    const uint8_t* sender_secret, size_t ssec_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* purpose, size_t purpose_len,
    CryptoBuffer* out);
/** One-shot open (auth-first). Needs the recipient's OWN public key for the binding. */
CRYPTO_API CryptoStatus cipherbird_sealed_open(
    int tier, const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_secret, size_t rsec_len,
    const uint8_t* recipient_public, size_t rpub_len,
    const uint8_t* sender_public, size_t spub_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* purpose, size_t purpose_len,
    CryptoBuffer* out);

/** Inspect public metadata (no secrets); addressed_to returns CIPHERBIRD_OK
 *  on a fingerprint match and CIPHERBIRD_E_VERIFY otherwise. */
CRYPTO_API CryptoStatus cipherbird_sealed_inspect(const uint8_t* envelope, size_t env_len, CryptoSealedInfo* out);
CRYPTO_API CryptoStatus cipherbird_sealed_addressed_to(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_public, size_t rpub_len);

/* Streaming: begin, (preamble), push*, then finalize(+trailer); free when done. */
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_begin(
    int tier, const uint8_t* recipient_public, size_t rpub_len,
    const uint8_t* sender_secret, size_t ssec_len,
    const uint8_t* purpose, size_t purpose_len,
    CryptoSealedSealer* out);
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_preamble(CryptoSealedSealer h, CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_push(
    CryptoSealedSealer h, const uint8_t* chunk, size_t chunk_len,
    CryptoBuffer* out);
/** Final ciphertext returned; the signed trailer is written to out_trailer. */
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_finalize(
    CryptoSealedSealer h, const uint8_t* last_chunk, size_t last_len, CryptoBuffer* out_trailer,
    CryptoBuffer* out);
CRYPTO_API void cipherbird_sealed_sealer_free(CryptoSealedSealer h);

/* Streaming open: begin, pull* (out_final=1 on the last chunk), then finalize(trailer). */
CRYPTO_API CryptoStatus cipherbird_sealed_opener_begin(
    int tier, const uint8_t* preamble, size_t pre_len,
    const uint8_t* recipient_secret, size_t rsec_len,
    const uint8_t* recipient_public, size_t rpub_len,
    const uint8_t* sender_public, size_t spub_len,
    const uint8_t* purpose, size_t purpose_len,
    CryptoSealedOpener* out);
CRYPTO_API CryptoStatus cipherbird_sealed_opener_pull(
    CryptoSealedOpener h, const uint8_t* ct, size_t ct_len, int* out_final,
    CryptoBuffer* out);
/** Verify the sender signature over the whole stream; *out is an empty
 *  buffer on success. */
CRYPTO_API CryptoStatus cipherbird_sealed_opener_finalize(
    CryptoSealedOpener h, const uint8_t* trailer, size_t trailer_len,
    CryptoBuffer* out);
CRYPTO_API void cipherbird_sealed_opener_free(CryptoSealedOpener h);

/** AES-256-GCM encrypt. Output: [nonce(12) | ciphertext | MAC(16)]. */
CRYPTO_API CryptoStatus cipherbird_aes256gcm_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** AES-256-GCM decrypt. */
CRYPTO_API CryptoStatus cipherbird_aes256gcm_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Check if AES-256-GCM is available on this CPU. */
CRYPTO_API int cipherbird_aes256gcm_available(void);

/* SecretStream (chunked streaming AEAD) */
/** Create an encryptor. Returns handle. key must be 32 bytes. */
CRYPTO_API CryptoStatus cipherbird_stream_enc_create(const uint8_t* key, CryptoStreamEncHandle* out);

/** Get the stream header (24 bytes). Must be sent to the decryptor. */
CRYPTO_API CryptoStatus cipherbird_stream_enc_header(CryptoStreamEncHandle h, CryptoBuffer* out);

/** Push a chunk. tag: 0=MESSAGE, 3=FINAL. */
CRYPTO_API CryptoStatus cipherbird_stream_enc_push(
    CryptoStreamEncHandle h,
    const uint8_t* plaintext, size_t pt_len, uint8_t tag,
    CryptoBuffer* out);

/** Destroy encryptor handle. */
CRYPTO_API void cipherbird_stream_enc_free(CryptoStreamEncHandle h);

/** Create a decryptor. key=32B, header=24B. */
CRYPTO_API CryptoStatus cipherbird_stream_dec_create(
    const uint8_t* key, const uint8_t* header,
    CryptoStreamDecHandle* out);

/** Pull a chunk. Returns plaintext. Sets *out_tag to the tag byte. */
CRYPTO_API CryptoStatus cipherbird_stream_dec_pull(
    CryptoStreamDecHandle h,
    const uint8_t* ciphertext, size_t ct_len, uint8_t* out_tag,
    CryptoBuffer* out);

/** Destroy decryptor handle. */
CRYPTO_API void cipherbird_stream_dec_free(CryptoStreamDecHandle h);

/* Asymmetric cryptography */

/* Ed25519 */
/** Generate an Ed25519 signing keypair. */
CRYPTO_API CryptoStatus cipherbird_ed25519_keygen(CryptoKeyPair* out);

/** Generate Ed25519 keypair from a 32-byte seed (deterministic). */
CRYPTO_API CryptoStatus cipherbird_ed25519_keygen_from_seed(const uint8_t* seed, size_t seed_len, CryptoKeyPair* out);

/** Sign a message. Returns 64-byte detached signature. */
CRYPTO_API CryptoStatus cipherbird_ed25519_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);

/** Verify a detached signature: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if
 *  not; a public key that is not 32 bytes is CIPHERBIRD_E_ARGUMENT. */
CRYPTO_API CryptoStatus cipherbird_ed25519_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len);

/* X25519 */
/** Generate an X25519 key agreement keypair. */
CRYPTO_API CryptoStatus cipherbird_x25519_keygen(CryptoKeyPair* out);

/** Compute X25519 shared secret (32 bytes). */
CRYPTO_API CryptoStatus cipherbird_x25519_shared_secret(
    const uint8_t* our_secret, size_t our_len,
    const uint8_t* their_public, size_t their_len,
    CryptoBuffer* out);

/* Box (authenticated encryption) */
/** Generate a Box keypair (X25519). */
CRYPTO_API CryptoStatus cipherbird_box_keygen(CryptoKeyPair* out);

/** Box encrypt: sender to recipient authenticated encryption. */
CRYPTO_API CryptoStatus cipherbird_box_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_pub, size_t rpub_len,
    const uint8_t* sender_sec, size_t ssec_len,
    CryptoBuffer* out);

/** Box decrypt. */
CRYPTO_API CryptoStatus cipherbird_box_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* sender_pub, size_t spub_len,
    const uint8_t* recipient_sec, size_t rsec_len,
    CryptoBuffer* out);

/* SealedBox (anonymous sender) */
/** SealedBox encrypt (anonymous sender). */
CRYPTO_API CryptoStatus cipherbird_sealedbox_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_pub, size_t rpub_len,
    CryptoBuffer* out);

/** SealedBox decrypt. */
CRYPTO_API CryptoStatus cipherbird_sealedbox_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* recipient_pub, size_t rpub_len,
    const uint8_t* recipient_sec, size_t rsec_len,
    CryptoBuffer* out);

/* Vault: 4-layer pipeline (Argon2id, BLAKE2b, XChaCha20, Ed25519) */

/** The kdf_preset values of the vault and keyring functions.
 *
 *  CIPHERBIRD_KDF_INTERACTIVE  Argon2id with 64 MiB on every seal and open
 *                              (about 0.07 s on an Apple M3 Max, several
 *                              times longer on a phone).
 *  CIPHERBIRD_KDF_SENSITIVE    Argon2id with 1 GiB on every seal and open
 *                              (about 1.8 s on an Apple M3 Max).
 *  CIPHERBIRD_KDF_WITHOUT_ARGON2  no per-message Argon2id: keyed BLAKE2b,
 *                              under a microsecond and no extra memory. Only
 *                              for a master key that is already a random key
 *                              of at least 32 bytes; it adds no work for an
 *                              attacker guessing a password, so passphrase
 *                              slots refuse it.
 *
 *  Argon2id makes every guess at the master key cost an attacker the same
 *  memory and time, which matters when the master key comes from something
 *  guessable. The price is that CPU time and memory on every call; leave it on
 *  unless the master key is random. A packet opens only with the preset it
 *  was sealed with. */
#define CIPHERBIRD_KDF_INTERACTIVE     0
#define CIPHERBIRD_KDF_SENSITIVE       1
#define CIPHERBIRD_KDF_WITHOUT_ARGON2  2

/** Create a vault from a master key of at least 32 bytes and a kdf_preset
 *  (CIPHERBIRD_KDF_INTERACTIVE, CIPHERBIRD_KDF_SENSITIVE or
 *  CIPHERBIRD_KDF_WITHOUT_ARGON2). CIPHERBIRD_E_ARGUMENT for a null or
 *  shorter key or an unknown preset. */
CRYPTO_API CryptoStatus cipherbird_vault_create(
    const uint8_t* master_key, size_t mk_len, int kdf_preset,
    CryptoVaultHandle* out);

/** Create a vault from a media entropy handle (file = key) and a kdf_preset
 *  (any CIPHERBIRD_KDF_ value). CIPHERBIRD_E_ARGUMENT for an unknown preset. */
CRYPTO_API CryptoStatus cipherbird_vault_from_entropy(
    CryptoEntropyHandle entropy, int kdf_preset,
    CryptoVaultHandle* out);

/** Seal plaintext through the vault pipeline. Returns a packet. */
CRYPTO_API CryptoStatus cipherbird_vault_seal(
    CryptoVaultHandle vault,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad,
    CryptoPacket* out);

/** Seal with entropy boost (two-factor: master key + media file). */
CRYPTO_API CryptoStatus cipherbird_vault_seal_boosted(
    CryptoVaultHandle vault,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad, CryptoEntropyHandle boost,
    CryptoPacket* out);

/** Open a vault packet. */
CRYPTO_API CryptoStatus cipherbird_vault_open(
    CryptoVaultHandle vault,
    const CryptoPacket* packet, const char* aad,
    CryptoBuffer* out);

/** Open with entropy boost. */
CRYPTO_API CryptoStatus cipherbird_vault_open_boosted(
    CryptoVaultHandle vault,
    const CryptoPacket* packet, const char* aad,
    CryptoEntropyHandle boost,
    CryptoBuffer* out);

/** Get the vault's Ed25519 public key. Caller must free the buffer. */
CRYPTO_API CryptoStatus cipherbird_vault_public_key(CryptoVaultHandle vault, CryptoBuffer* out);

/** Serialise a packet to flat bytes. */
CRYPTO_API CryptoStatus cipherbird_packet_serialise(const CryptoPacket* packet, CryptoBuffer* out);

/** Deserialise flat bytes to a packet. */
CRYPTO_API CryptoStatus cipherbird_packet_deserialise(
    const uint8_t* data, size_t len,
    CryptoPacket* out);

/** Destroy a vault handle. */
CRYPTO_API void cipherbird_vault_free(CryptoVaultHandle vault);

/* Asymmetric Vault: Alice to Bob authenticated encryption */

/** Generate a full asymmetric key bundle (X25519 + Ed25519). */
CRYPTO_API CryptoStatus cipherbird_asym_bundle_generate(CryptoAsymBundle* out);

/** Seal: sender encrypts for recipient with signature. */
CRYPTO_API CryptoStatus cipherbird_asym_vault_seal(
    const CryptoAsymBundle* sender,
    const uint8_t* recipient_box_pub, size_t rpub_len,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad,
    CryptoPacket* out);

/** Open: recipient decrypts and verifies sender's signature. */
CRYPTO_API CryptoStatus cipherbird_asym_vault_open(
    const CryptoPacket* packet,
    const CryptoAsymBundle* recipient,
    const uint8_t* sender_sign_pub, size_t spub_len,
    const char* aad,
    CryptoBuffer* out);

/* Media Entropy: LavaRand-inspired key derivation from files
 *
 * The core concept: any media file (photo, audio, video) becomes
 * a cryptographic key source. Pixel noise, thermal noise, sensor
 * jitter, all contain physical entropy no algorithm can predict. */

/**
 * Harvest entropy from a file (LavaRand mode).
 * Mixes system entropy, different keys every call.
 * Best for session keys.
 */
CRYPTO_API CryptoStatus cipherbird_entropy_from_file(
    const char* path,
    CryptoEntropyHandle* out);

/**
 * Harvest entropy from a file (deterministic mode).
 * Same file always produces same keys, cross-process reproducible.
 * Best for key agreement: "we both have the same photo."
 */
CRYPTO_API CryptoStatus cipherbird_entropy_from_file_deterministic(
    const char* path,
    CryptoEntropyHandle* out);

/** Harvest with an explicit source policy. deterministic != 0 skips the
 *  system-entropy mix. min_bits_per_byte is the SP 800-90B min-entropy
 *  floor (the default harvest uses 1.0; 0 accepts any file) and
 *  require_rct != 0 refuses a file that fails the repetition-count test.
 *  The adaptive-proportion test is always reported, never required here. */
CRYPTO_API CryptoStatus cipherbird_entropy_from_file_with_policy(
    const char* path, int deterministic, double min_bits_per_byte, int require_rct,
    CryptoEntropyHandle* out);

/**
 * Harvest entropy from multiple files (LavaRand mode).
 * Combined entropy exceeds any single source.
 */
CRYPTO_API CryptoStatus cipherbird_entropy_from_files(
    const char** paths, size_t count,
    CryptoEntropyHandle* out);

/**
 * Harvest entropy from multiple files (deterministic mode).
 */
CRYPTO_API CryptoStatus cipherbird_entropy_from_files_deterministic(
    const char** paths, size_t count,
    CryptoEntropyHandle* out);

/** Get all 6 domain-separated keys at once. */
CRYPTO_API CryptoStatus cipherbird_entropy_derive_all(CryptoEntropyHandle h, CryptoDerivedKeys* out);

/** Get a single 32-byte symmetric key. */
CRYPTO_API CryptoStatus cipherbird_entropy_symmetric_key(CryptoEntropyHandle h, CryptoBuffer* out);

/** Get the 64-byte raw mixed entropy. */
CRYPTO_API CryptoStatus cipherbird_entropy_raw(CryptoEntropyHandle h, CryptoBuffer* out);

/** Get the 32-byte entropy boost key (for two-factor vault). */
CRYPTO_API CryptoStatus cipherbird_entropy_boost(CryptoEntropyHandle h, CryptoBuffer* out);

/** Get entropy info (file path, size, bits). */
CRYPTO_API CryptoStatus cipherbird_entropy_info(CryptoEntropyHandle h, CryptoEntropyInfo* out);

/** Get a full asymmetric bundle (X25519 + Ed25519) from entropy. */
CRYPTO_API CryptoStatus cipherbird_entropy_asym_bundle(
    CryptoEntropyHandle h,
    CryptoAsymBundle* out);

/** Refresh system entropy in-place (for long-lived sessions). */
CRYPTO_API CryptoStatus cipherbird_entropy_refresh(CryptoEntropyHandle h);

/** Destroy an entropy handle. */
CRYPTO_API void cipherbird_entropy_free(CryptoEntropyHandle h);

/* Entropy convenience functions (no handle needed) */
/** One-liner: get a 32-byte key from a file. */
CRYPTO_API CryptoStatus cipherbird_key_from_file(const char* path, CryptoBuffer* out);

/**
 * One-liner: encrypt plaintext using a file as the key.
 * Uses deterministic mode internally so the same file can decrypt.
 */
CRYPTO_API CryptoStatus cipherbird_seal_from_file(
    const char* path, const char* plaintext, const char* aad,
    CryptoPacket* out);

/** One-liner: decrypt a packet using a file as the key. */
CRYPTO_API CryptoStatus cipherbird_open_from_file(
    const char* path, const CryptoPacket* packet, const char* aad,
    CryptoBuffer* out);

/* Media entropy on bytes: the key media is read from memory, never from a
 * file, and the same bytes as a file give the same deterministic keys. */

/** cipherbird_entropy_from_file_with_policy over bytes held in memory. */
CRYPTO_API CryptoStatus cipherbird_entropy_from_bytes(
    const uint8_t* media, size_t media_len, int deterministic,
    double min_bits_per_byte, int require_rct,
    CryptoEntropyHandle* out);

/** cipherbird_key_from_file over bytes held in memory. */
CRYPTO_API CryptoStatus cipherbird_key_from_bytes(const uint8_t* media, size_t media_len, CryptoBuffer* out);

/** cipherbird_seal_from_file with the key media held in memory. */
CRYPTO_API CryptoStatus cipherbird_seal_with_bytes(
    const uint8_t* media, size_t media_len, const char* plaintext, const char* aad,
    CryptoPacket* out);

/** cipherbird_open_from_file with the key media held in memory. */
CRYPTO_API CryptoStatus cipherbird_open_with_bytes(
    const uint8_t* media, size_t media_len, const CryptoPacket* packet, const char* aad,
    CryptoBuffer* out);

/* BLAKE3: fast parallelizable hash (requires libblake3, -DCIPHERBIRD_BLAKE3=ON) */

/** BLAKE3 hash. out_len=0 defaults to 32 bytes. Extendable output. */
CRYPTO_API CryptoStatus cipherbird_blake3(const uint8_t* msg, size_t msg_len,
                                                size_t out_len,
                                                CryptoBuffer* out);

/** BLAKE3 keyed MAC. key must be exactly 32 bytes. */
CRYPTO_API CryptoStatus cipherbird_blake3_keyed(const uint8_t* msg, size_t msg_len,
                                                      const uint8_t* key, size_t key_len,
                                                      size_t out_len,
                                                      CryptoBuffer* out);

/** BLAKE3 key derivation. context is a domain string. */
CRYPTO_API CryptoStatus cipherbird_blake3_derive_key(const char* context,
                                                           const uint8_t* ikm, size_t ikm_len,
                                                           size_t out_len,
                                                           CryptoBuffer* out);

/** Create an incremental BLAKE3 hasher. Pass key=NULL (key_len ignored) for
 *  plain hashing, or a 32-byte key for keyed (MAC) mode.
 *  CIPHERBIRD_E_UNAVAILABLE when BLAKE3 is not enabled, CIPHERBIRD_E_ARGUMENT
 *  when the key length is wrong. Not thread-safe, one
 *  handle per thread. Free with cipherbird_blake3_hasher_free(). */
CRYPTO_API CryptoStatus cipherbird_blake3_hasher_create(const uint8_t* key,
                                                              size_t key_len,
                                                              CryptoBlake3Handle* out);

/** Feed bytes into the hasher. CIPHERBIRD_E_ARGUMENT on a NULL handle,
 *  CIPHERBIRD_E_STATE after finalize. */
CRYPTO_API CryptoStatus cipherbird_blake3_hasher_update(CryptoBlake3Handle h,
                                               const uint8_t* data, size_t len);

/** Produce the digest. out_len=0 defaults to 32 bytes (extendable output).
 *  The handle accepts no further updates but must still be freed. Calling
 *  finalize twice is an error. */
CRYPTO_API CryptoStatus cipherbird_blake3_hasher_finalize(
    CryptoBlake3Handle h, size_t out_len,
    CryptoBuffer* out);

/** Free an incremental hasher. Safe on NULL. */
CRYPTO_API void cipherbird_blake3_hasher_free(CryptoBlake3Handle h);

/* Noise XX: Noise_XX_25519_ChaChaPoly_SHA256 secure channel
 *
 * Handshake: the initiator writes message 0, the responder message 1, the
 * initiator message 2 (each write_message on one side pairs with a
 * read_message on the other). Once cipherbird_noise_handshake_finished()
 * returns 1, call cipherbird_noise_split() and use encrypt/decrypt. Records
 * are ordered per direction (sequential nonces), deliver them in order.
 * Handles are NOT thread-safe. */

/** Create a Noise XX state. initiator: 1 = initiator, 0 = responder.
 *  static_* is the local X25519 keypair (32-byte public, 32-byte secret;
 *  see cipherbird_x25519_keygen). prologue may be NULL/0, both sides must
 *  use identical bytes. CIPHERBIRD_E_ARGUMENT on bad key lengths. Free with
 *  cipherbird_noise_free(). */
CRYPTO_API CryptoStatus cipherbird_noise_create(
    int initiator,
    const uint8_t* static_public, size_t static_public_len,
    const uint8_t* static_secret, size_t static_secret_len,
    const uint8_t* prologue, size_t prologue_len,
    CryptoNoiseHandle* out);

/** Produce the next handshake message (this side's turn), embedding an
 *  optional payload. */
CRYPTO_API CryptoStatus cipherbird_noise_write_message(
    CryptoNoiseHandle h, const uint8_t* payload, size_t payload_len,
    CryptoBuffer* out);

/** Consume the peer's handshake message; returns its embedded payload. */
CRYPTO_API CryptoStatus cipherbird_noise_read_message(
    CryptoNoiseHandle h, const uint8_t* message, size_t message_len,
    CryptoBuffer* out);

/** 1 once all three handshake messages are processed. */
CRYPTO_API int cipherbird_noise_handshake_finished(CryptoNoiseHandle h);

/** The 32-byte handshake hash (channel binding). Valid any time; both
 *  sides agree on it after the handshake completes. */
CRYPTO_API CryptoStatus cipherbird_noise_handshake_hash(CryptoNoiseHandle h, CryptoBuffer* out);

/** The peer's static X25519 public key learned during the handshake
 *  (32 bytes). Pin/verify it to prevent MITM. Errors before it is known. */
CRYPTO_API CryptoStatus cipherbird_noise_remote_static(CryptoNoiseHandle h, CryptoBuffer* out);

/** Derive the transport cipher states (Noise Split). CIPHERBIRD_E_STATE if
 *  the handshake is not finished or split was already called. */
CRYPTO_API CryptoStatus cipherbird_noise_split(CryptoNoiseHandle h);

/** Encrypt one transport record (after split). Output = ciphertext|tag. */
CRYPTO_API CryptoStatus cipherbird_noise_encrypt(
    CryptoNoiseHandle h, const uint8_t* plaintext, size_t pt_len,
    const uint8_t* ad, size_t ad_len,
    CryptoBuffer* out);

/** Decrypt one transport record (after split). */
CRYPTO_API CryptoStatus cipherbird_noise_decrypt(
    CryptoNoiseHandle h, const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* ad, size_t ad_len,
    CryptoBuffer* out);

/** Decrypt the transport record that was sent at `nonce_counter`, without
 *  advancing the session's own counter.
 *
 *  Records are sealed under (key, counter), so once a receiver knows a
 *  record's counter it can open that record on its own. This exists so a
 *  receiver can open several records at once: `cipherbird_noise_decrypt`
 *  is serial only because it owns the counter.
 *
 *  Re-entrant, safe to call concurrently on ONE handle, because it does
 *  not mutate the session.
 *
 *  CALLER'S DUTY, and the library cannot check any of it:
 *   - Assign each record the counter its sender used, counting from 0 in
 *     arrival order for that direction.
 *   - Open each counter at most once and reassemble plaintexts in order.
 *     Statelessly, a replayed record is indistinguishable from a fresh
 *     one; ordering and single-use are the caller's to enforce.
 *   - Do NOT mix this with `cipherbird_noise_encrypt`/`_decrypt` on the
 *     same handle concurrently: those mutate the session, and a
 *     concurrent mutation alongside this is a data race.
 *
 *  There is deliberately no explicit-nonce ENCRYPT counterpart. Sealing
 *  twice under one (key, counter) leaks the XOR of both plaintexts and
 *  the Poly1305 one-time key, which yields forgery; nonce choice stays
 *  inside the library where it cannot repeat. Opening carries no such
 *  risk, the tag binds the counter, so a record only authenticates
 *  under the counter its sender actually used. */
CRYPTO_API CryptoStatus cipherbird_noise_decrypt_at(
    CryptoNoiseHandle h, uint64_t nonce_counter,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* ad, size_t ad_len,
    CryptoBuffer* out);

/** Free a Noise state. Safe on NULL. */
CRYPTO_API void cipherbird_noise_free(CryptoNoiseHandle h);

/* HMAC-SHA256 & HKDF-SHA256 */

/** HMAC-SHA256 compute. Key must be >= 32 bytes. */
CRYPTO_API CryptoStatus cipherbird_hmac_sha256(const uint8_t* msg, size_t msg_len,
                                                     const uint8_t* key, size_t key_len,
                                                     CryptoBuffer* out);

/** HMAC-SHA256 verify: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_hmac_sha256_verify(const uint8_t* msg, size_t msg_len,
                                             const uint8_t* mac, size_t mac_len,
                                             const uint8_t* key, size_t key_len);

/** HKDF-SHA256 extract: PRK = HMAC(salt, IKM). salt may be NULL for default. */
CRYPTO_API CryptoStatus cipherbird_hkdf_extract(const uint8_t* salt, size_t salt_len,
                                                      const uint8_t* ikm, size_t ikm_len,
                                                      CryptoBuffer* out);

/** HKDF-SHA256 expand: OKM from PRK + info. */
CRYPTO_API CryptoStatus cipherbird_hkdf_expand(const uint8_t* prk, size_t prk_len,
                                                     const uint8_t* info, size_t info_len,
                                                     size_t out_len,
                                                     CryptoBuffer* out);

/** HKDF-SHA256 one-shot: extract + expand. */
CRYPTO_API CryptoStatus cipherbird_hkdf_derive(const uint8_t* ikm, size_t ikm_len,
                                                     const uint8_t* salt, size_t salt_len,
                                                     const uint8_t* info, size_t info_len,
                                                     size_t out_len,
                                                     CryptoBuffer* out);

/* Post-Quantum: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)
 * Requires liboqs, -DCIPHERBIRD_PQ=ON */

/** KEM encapsulation result (ciphertext + shared secret). */
typedef struct {
    CryptoBuffer ciphertext;
    CryptoBuffer shared_secret;
} CryptoKemEncapsResult;

/** Free a CryptoKemEncapsResult. */
CRYPTO_API void cipherbird_kem_encaps_free(CryptoKemEncapsResult* r);

/* ML-KEM (FIPS 203) */
/** ML-KEM parameter sets for every level argument; any other value selects
 *  ML-KEM-768. */
#define CIPHERBIRD_ML_KEM_512  0
#define CIPHERBIRD_ML_KEM_768  1
#define CIPHERBIRD_ML_KEM_1024 2

/** ML-KEM keygen at a CIPHERBIRD_ML_KEM_* level. */
CRYPTO_API CryptoStatus cipherbird_ml_kem_keygen(int level, CryptoKeyPair* out);

/** ML-KEM encapsulate. Produces ciphertext + shared_secret. */
CRYPTO_API CryptoStatus cipherbird_ml_kem_encapsulate(
    const uint8_t* public_key, size_t pk_len, int level,
    CryptoKemEncapsResult* out);

/** ML-KEM decapsulate. Returns shared_secret (32 bytes). */
CRYPTO_API CryptoStatus cipherbird_ml_kem_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len, int level,
    CryptoBuffer* out);

/* Hybrid KEM (X25519 + ML-KEM-768)
 *   One shared secret from both a classical (X25519) and a post-quantum
 *   (ML-KEM-768) KEM; secure while either remains unbroken. Keys/ciphertexts
 *   are concatenated: x25519_part(32) || ml_kem_768_part. No level argument , 
 *   the pairing is fixed to NIST L3. NOT wire-compatible with TLS/X-Wing. */

/** Hybrid KEM keygen: returns public_key/secret_key (concatenated layout). */
CRYPTO_API CryptoStatus cipherbird_hybrid_kem_keygen(CryptoKeyPair* out);

/** Hybrid KEM encapsulate. Produces ciphertext + 32-byte shared_secret. */
CRYPTO_API CryptoStatus cipherbird_hybrid_kem_encapsulate(
    const uint8_t* public_key, size_t pk_len,
    CryptoKemEncapsResult* out);

/** Hybrid KEM decapsulate. Returns shared_secret (32 bytes). */
CRYPTO_API CryptoStatus cipherbird_hybrid_kem_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);

/* Hybrid KEM (X25519 + sntrup761)
 *   A SECOND hybrid, using Streamlined NTRU Prime 761 (a different lattice
 *   family than ML-KEM) for defense-in-diversity. Same concatenated layout:
 *   x25519_part(32) || sntrup761_part. Always liboqs-backed. NOT wire-compatible
 *   with OpenSSH's sntrup761x25519-sha512. */

/** sntrup761 hybrid keygen: returns public_key/secret_key (concatenated layout). */
CRYPTO_API CryptoStatus cipherbird_sntrup_x25519_keygen(CryptoKeyPair* out);

/** sntrup761 hybrid encapsulate. Produces ciphertext + 32-byte shared_secret. */
CRYPTO_API CryptoStatus cipherbird_sntrup_x25519_encapsulate(
    const uint8_t* public_key, size_t pk_len,
    CryptoKemEncapsResult* out);

/** sntrup761 hybrid decapsulate. Returns shared_secret (32 bytes). */
CRYPTO_API CryptoStatus cipherbird_sntrup_x25519_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);

/* Session: PQ forward-secret ratchet (hybrid KEM Double Ratchet)
 *   A live channel with forward secrecy + post-compromise security, all
 *   post-quantum. Stateful, a CryptoSession is an opaque handle; free it with
 *   cipherbird_session_free. Handshake: the responder publishes a prekey (a
 *   hybrid-KEM keypair); the initiator encapsulates to it. Requires PQ. */

/** Opaque ratchet session handle. */
typedef struct cipherbird_session_s* CryptoSession;

/** Responder: generate a prekey (hybrid-KEM keypair). Publish public_key. */
CRYPTO_API CryptoStatus cipherbird_session_generate_prekey(CryptoKeyPair* out);

/** Initiator: start a session to responder_prekey_public. The returned handle's
 *  cipherbird_session_handshake() is the message to send to the responder. */
CRYPTO_API CryptoStatus cipherbird_session_initiate(
    const uint8_t* responder_prekey_public, size_t pk_len,
    CryptoSession* out);

/** The handshake message an initiator session must send (empty on a responder). */
CRYPTO_API CryptoStatus cipherbird_session_handshake(CryptoSession h, CryptoBuffer* out);

/** Responder: accept an incoming handshake with your prekey (public + secret). */
CRYPTO_API CryptoStatus cipherbird_session_accept(
    const uint8_t* handshake, size_t hs_len,
    const uint8_t* prekey_public, size_t pk_len,
    const uint8_t* prekey_secret, size_t sk_len,
    CryptoSession* out);

/** Encrypt the next outgoing message (advances the sending ratchet). */
CRYPTO_API CryptoStatus cipherbird_session_encrypt(
    CryptoSession h, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Decrypt an incoming message (handles ratchet turns + out-of-order; transactional). */
CRYPTO_API CryptoStatus cipherbird_session_decrypt(
    CryptoSession h, const uint8_t* msg, size_t msg_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);

/** Free a session handle. */
CRYPTO_API void cipherbird_session_free(CryptoSession h);

/* ML-DSA (FIPS 204) */
/** ML-DSA parameter sets for every level argument; any other value selects
 *  ML-DSA-65. */
#define CIPHERBIRD_ML_DSA_44 0
#define CIPHERBIRD_ML_DSA_65 1
#define CIPHERBIRD_ML_DSA_87 2

/** ML-DSA keygen at a CIPHERBIRD_ML_DSA_* level. */
CRYPTO_API CryptoStatus cipherbird_ml_dsa_keygen(int level, CryptoKeyPair* out);

/** ML-DSA sign. Returns detached signature. */
CRYPTO_API CryptoStatus cipherbird_ml_dsa_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len, int level,
    CryptoBuffer* out);

/** ML-DSA verify: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_ml_dsa_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len, int level);

/* Hybrid signature (Ed25519 + ML-DSA-65)
 *   Both must verify. Keys/sig concatenated: ed25519_part || ml_dsa_part. */
CRYPTO_API CryptoStatus cipherbird_hybrid_sig_keygen(CryptoKeyPair* out);
CRYPTO_API CryptoStatus cipherbird_hybrid_sig_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_hybrid_sig_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len);

/* SLH-DSA (FIPS 205) */
/** SLH-DSA parameter sets for every level argument (any other value selects
 *  128f) and hash families for every hash_family argument (any other value
 *  selects SHA2). */
#define CIPHERBIRD_SLH_DSA_128S 0
#define CIPHERBIRD_SLH_DSA_128F 1
#define CIPHERBIRD_SLH_DSA_192S 2
#define CIPHERBIRD_SLH_DSA_192F 3
#define CIPHERBIRD_SLH_DSA_256S 4
#define CIPHERBIRD_SLH_DSA_256F 5
#define CIPHERBIRD_SLH_DSA_SHA2  0
#define CIPHERBIRD_SLH_DSA_SHAKE 1

/** SLH-DSA keygen at a CIPHERBIRD_SLH_DSA_* level and hash family. */
CRYPTO_API CryptoStatus cipherbird_slh_dsa_keygen(int level, int hash_family, CryptoKeyPair* out);

/** SLH-DSA sign. Returns signature. */
CRYPTO_API CryptoStatus cipherbird_slh_dsa_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len, int level, int hash_family,
    CryptoBuffer* out);

/** SLH-DSA verify: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_slh_dsa_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len, int level, int hash_family);

/* BLS12-381: Aggregate signatures (requires blst, -DCIPHERBIRD_BLS=ON) */

/** BLS keygen (random). sk=32B, pk=48B. */
CRYPTO_API CryptoStatus cipherbird_bls_keygen(CryptoKeyPair* out);

/** BLS keygen from IKM (deterministic). ikm must be >= 32 bytes. A shorter or
 *  null ikm is CIPHERBIRD_E_ARGUMENT and leaves *out zeroed. */
CRYPTO_API CryptoStatus cipherbird_bls_keygen_from_ikm(const uint8_t* ikm, size_t ikm_len, CryptoKeyPair* out);

/** BLS sign. Returns 96-byte compressed G2 signature. */
CRYPTO_API CryptoStatus cipherbird_bls_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);

/** BLS verify: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_bls_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len);

/** BLS aggregate N signatures into 1. sigs = array of 96-byte signatures. */
CRYPTO_API CryptoStatus cipherbird_bls_aggregate(
    const uint8_t* const* sigs, const size_t* sig_lens, size_t count,
    CryptoBuffer* out);

/** BLS aggregate verify. msgs/pks = arrays of messages/public keys. */
CRYPTO_API CryptoStatus cipherbird_bls_aggregate_verify(
    const uint8_t* const* msgs, const size_t* msg_lens,
    const uint8_t* const* pks,  const size_t* pk_lens,
    size_t count,
    const uint8_t* agg_sig, size_t agg_sig_len);

/* FROST(Ed25519, SHA-512): t-of-n threshold Schnorr signatures (RFC 9591)
 *   Output is a standard 64-byte Ed25519 signature; verifiers need not know
 *   the threshold setup. libsodium only, no extra deps, no build guard.
 *
 *   A round's commitments are passed as three parallel arrays of length
 *   `count`: identifiers[i] (uint16), hiding_commits[i*32 ..], and
 *   binding_commits[i*32 ..].  Signature shares are `count` contiguous
 *   32-byte scalars.  All scalars/points are 32 bytes; a signature is 64. */

/** Trusted-dealer keygen output. Share k (0-based) has identifier k+1. */
typedef struct {
    CryptoBuffer group_public_key;  /**< 32 B */
    CryptoBuffer secret_shares;     /**< count * 32 B, secret scalars sk_i */
    CryptoBuffer public_shares;     /**< count * 32 B, points PK_i (verify_share) */
    size_t       count;             /**< number of participants (n) */
} CryptoFrostKeyGen;

/** Free a CryptoFrostKeyGen (zeroises secret shares). */
CRYPTO_API void cipherbird_frost_keygen_free(CryptoFrostKeyGen* kg);

/** Round-1 commit output: two secret nonces + their public commitments. */
typedef struct {
    CryptoBuffer hiding_nonce;    /**< 32 B secret scalar */
    CryptoBuffer binding_nonce;   /**< 32 B secret scalar */
    CryptoBuffer hiding_commit;   /**< 32 B point (share to coordinator) */
    CryptoBuffer binding_commit;  /**< 32 B point (share to coordinator) */
} CryptoFrostCommit;

/** Free a CryptoFrostCommit (zeroises nonces). */
CRYPTO_API void cipherbird_frost_commit_free(CryptoFrostCommit* c);

/** keygen(n,t): split a random group key into n shares, any t of which sign. */
CRYPTO_API CryptoStatus cipherbird_frost_keygen(uint16_t n, uint16_t t, CryptoFrostKeyGen* out);

/** Round 1: fresh random nonce pair + public commitment for a share. */
CRYPTO_API CryptoStatus cipherbird_frost_commit(
    const uint8_t* share_secret, size_t sk_len, uint16_t identifier,
    CryptoFrostCommit* out);

/** Deterministic round-1 commit from caller-supplied nonces (test vectors). */
CRYPTO_API CryptoStatus cipherbird_frost_commit_with_nonces(
    uint16_t identifier,
    const uint8_t* hiding_nonce, size_t hn_len,
    const uint8_t* binding_nonce, size_t bn_len,
    CryptoFrostCommit* out);

/** Round 2: this participant's 32-byte signature share. */
CRYPTO_API CryptoStatus cipherbird_frost_sign(
    uint16_t identifier,
    const uint8_t* share_secret, size_t sk_len,
    const uint8_t* group_public_key, size_t gpk_len,
    const uint8_t* hiding_nonce, size_t hn_len,
    const uint8_t* binding_nonce, size_t bn_len,
    const uint8_t* msg, size_t msg_len,
    const uint16_t* ids,
    const uint8_t* hiding_commits,
    const uint8_t* binding_commits,
    size_t count,
    CryptoBuffer* out);

/** Aggregate `count` signature shares into one 64-byte Ed25519 signature. */
CRYPTO_API CryptoStatus cipherbird_frost_aggregate(
    const uint8_t* group_public_key, size_t gpk_len,
    const uint8_t* msg, size_t msg_len,
    const uint16_t* ids,
    const uint8_t* hiding_commits,
    const uint8_t* binding_commits,
    size_t count,
    const uint8_t* sig_shares /* count * 32 B */,
    CryptoBuffer* out);

/** Verify an aggregate signature with standard Ed25519: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_frost_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* group_public_key, size_t gpk_len);

/** Verify one participant's signature share: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_frost_verify_share(
    uint16_t identifier,
    const uint8_t* public_share, size_t ps_len,
    const uint8_t* sig_share, size_t ss_len,
    const uint8_t* commit_hiding, size_t ch_len,
    const uint8_t* commit_binding, size_t cb_len,
    const uint8_t* group_public_key, size_t gpk_len,
    const uint8_t* msg, size_t msg_len,
    const uint16_t* ids,
    const uint8_t* hiding_commits,
    const uint8_t* binding_commits,
    size_t count);

/* HPKE: Hybrid Public Key Encryption (RFC 9180)
 *   KEM = DHKEM(X25519, HKDF-SHA256). Wire-standard; interoperates with any
 *   conformant HPKE (TLS ECH, MLS, Oblivious HTTP).
 *
 *   Selector ints, the CIPHERBIRD_HPKE_* constants below (the IANA ids):
 *     kdf  : HKDF-SHA256 or HKDF-SHA512; any other value selects HKDF-SHA256
 *     aead : AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 or export-only; any
 *            other value selects ChaCha20Poly1305 (AES-GCM needs the
 *            OpenSSL-enabled build)
 *     mode : base, psk, auth or auth+psk; any other value selects base
 *   Unused byte-string args (psk/psk_id/skS/pkS for modes that don't need them)
 *   may be passed as NULL/0. */

#define CIPHERBIRD_HPKE_KDF_HKDF_SHA256 1
#define CIPHERBIRD_HPKE_KDF_HKDF_SHA512 3
#define CIPHERBIRD_HPKE_AEAD_AES_128_GCM 1
#define CIPHERBIRD_HPKE_AEAD_AES_256_GCM 2
#define CIPHERBIRD_HPKE_AEAD_CHACHA20_POLY1305 3
#define CIPHERBIRD_HPKE_AEAD_EXPORT_ONLY 0xFFFF
#define CIPHERBIRD_HPKE_MODE_BASE 0
#define CIPHERBIRD_HPKE_MODE_PSK 1
#define CIPHERBIRD_HPKE_MODE_AUTH 2
#define CIPHERBIRD_HPKE_MODE_AUTH_PSK 3

/** Opaque one-directional HPKE context (holds AEAD key + sequence + exporter). */
typedef struct cipherbird_hpke_context_s* CryptoHpkeContext;

/** Random X25519 key pair (pk 32 B, sk 32 B) for HPKE. */
CRYPTO_API CryptoStatus cipherbird_hpke_keygen(CryptoKeyPair* out);

/** Deterministic DHKEM(X25519).DeriveKeyPair from input keying material. */
CRYPTO_API CryptoStatus cipherbird_hpke_derive_keypair(const uint8_t* ikm, size_t ikm_len, CryptoKeyPair* out);

/** Sender setup. On success returns a context handle and writes the KEM
 *  encapsulation to *out_enc (free with cipherbird_buffer_free) and the
 *  context to *out. */
CRYPTO_API CryptoStatus cipherbird_hpke_setup_s(
    int kdf, int aead, int mode,
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* skS, size_t skS_len,
    CryptoBuffer* out_enc,
    CryptoHpkeContext* out);

/** Receiver setup: the context handle in *out. */
CRYPTO_API CryptoStatus cipherbird_hpke_setup_r(
    int kdf, int aead, int mode,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* skR, size_t skR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* pkS, size_t pkS_len,
    CryptoHpkeContext* out);

/** Sender: AEAD-seal the next message (advances the context sequence). */
CRYPTO_API CryptoStatus cipherbird_hpke_seal(
    CryptoHpkeContext h, const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t pt_len,
    CryptoBuffer* out);

/** Receiver: AEAD-open the next message (advances the context sequence). */
CRYPTO_API CryptoStatus cipherbird_hpke_open(
    CryptoHpkeContext h, const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len,
    CryptoBuffer* out);

/** Derive a `length`-byte secret bound to this context (RFC 9180 section 5.3). */
CRYPTO_API CryptoStatus cipherbird_hpke_export(
    CryptoHpkeContext h, const uint8_t* exporter_context, size_t ctx_len, size_t length,
    CryptoBuffer* out);

/** Release an HPKE context (zeroises its key material). */
CRYPTO_API void cipherbird_hpke_context_free(CryptoHpkeContext h);

/* ECVRF: Verifiable Random Function (RFC 9381) ECVRF-
 * EDWARDS25519-SHA512-TAI. A public-key PRF: the secret-key holder maps an
 * input to a unique, unpredictable 64-byte output plus an 80-byte proof
 * anyone can verify with the public key. libsodium only, no build guard. */

/** Fresh Ed25519-style key pair (pk 32 B, sk = 32-byte seed). */
CRYPTO_API CryptoStatus cipherbird_ecvrf_keygen(CryptoKeyPair* out);

/** Derive the public key Y = x*B from a 32-byte secret seed. */
CRYPTO_API CryptoStatus cipherbird_ecvrf_public_key(const uint8_t* sk, size_t sk_len, CryptoBuffer* out);

/** Prove: returns the 80-byte proof pi for (sk, alpha). */
CRYPTO_API CryptoStatus cipherbird_ecvrf_prove(
    const uint8_t* sk, size_t sk_len, const uint8_t* alpha, size_t alpha_len,
    CryptoBuffer* out);

/** proof_to_hash: returns the 64-byte VRF output beta for a proof. */
CRYPTO_API CryptoStatus cipherbird_ecvrf_proof_to_hash(const uint8_t* pi, size_t pi_len, CryptoBuffer* out);

/** Verify: the 64-byte beta in *out when the proof is valid,
 *  CIPHERBIRD_E_VERIFY when it is not. */
CRYPTO_API CryptoStatus cipherbird_ecvrf_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* alpha, size_t alpha_len,
    const uint8_t* pi, size_t pi_len,
    CryptoBuffer* out);

/* BBS Signatures: multi-message signatures + zero-knowledge selective
 *   disclosure (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256).
 *   The privacy primitive for anonymous credentials: sign a vector of messages,
 *   then derive a proof revealing only a chosen subset. Requires blst.
 *
 *   Messages cross as parallel arrays: msgs[i] (pointer) + msg_lens[i] (length),
 *   msg_count entries. Disclosed indexes are `disclosed_count` uint64 positions
 *   into the message vector (0-based). Sizes: sk 32 B, pk 96 B, signature 80 B. */

/** BBS KeyGen from key material (>= 32 B) + optional key info. pk 96 B, sk 32 B.
 *  On failure *out stays zeroed. */
CRYPTO_API CryptoStatus cipherbird_bbs_keygen(
    const uint8_t* key_material, size_t km_len, const uint8_t* key_info, size_t ki_len,
    CryptoKeyPair* out);

/** Derive the 96-byte public key from a 32-byte secret key. */
CRYPTO_API CryptoStatus cipherbird_bbs_sk_to_pk(const uint8_t* sk, size_t sk_len, CryptoBuffer* out);

/** Sign a vector of messages into an 80-byte signature. */
CRYPTO_API CryptoStatus cipherbird_bbs_sign(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    CryptoBuffer* out);

/** Verify a signature over a vector of messages: CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_bbs_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count);

/** Derive a selective-disclosure proof. `msgs` is the FULL signed vector;
 *  `disclosed_indexes` (uint64, 0-based) selects which to reveal. An index
 *  out of range, a repeated index or a signature that does not decode is an
 *  error. */
CRYPTO_API CryptoStatus cipherbird_bbs_proof_gen(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint64_t* disclosed_indexes, size_t disclosed_count,
    CryptoBuffer* out);

/** Verify a selective-disclosure proof. `disclosed_msgs` are the revealed
 *  messages, aligned with `disclosed_indexes`. CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_bbs_proof_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* proof, size_t proof_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* const* disclosed_msgs, const size_t* disclosed_lens, size_t disclosed_count,
    const uint64_t* disclosed_indexes, size_t indexes_count);

/* BBS per-verifier pseudonyms + blind issuance
 * draft-irtf-cfrg-bbs-per-verifier-linkability-02 (coupled with blind issuance).
 * Pseudonym-suite api_id is applied internally. Scalars (prover_nyms,
 * nym_secrets, secret_prover_blind, signer_nym_entropy) are 32-byte big-endian.
 * All require blst; without it every call returns CIPHERBIRD_E_UNAVAILABLE. */

/** Holder: commit to committed_messages + prover_nyms (scalars the issuer must
 *  not learn). Returns commitment_with_proof; secret_prover_blind (32 B) via the
 *  out-param, the holder keeps it to finalize/prove later. */
CRYPTO_API CryptoStatus cipherbird_bbs_commit_with_nym(
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* const* prover_nyms, const size_t* nym_lens, size_t nym_count,
    CryptoBuffer* secret_prover_blind,
    CryptoBuffer* out);

/** Issuer: blind-sign over the commitment + own messages, adding
 *  signer_nym_entropy to the last nym slot. Returns an 80-byte signature.
 *  The commitment's proof of knowledge is verified first; a malformed or
 *  forged commitment, a key of the wrong size or entropy that is not 32 bytes
 *  returns an error and signs nothing. */
CRYPTO_API CryptoStatus cipherbird_bbs_blind_sign_with_nym(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* commitment_with_proof, size_t commit_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint8_t* signer_nym_entropy, size_t entropy_len, uint64_t length_nym_vector,
    CryptoBuffer* out);

/** Holder: nym_secrets = prover_nyms with the last element += signer_nym_entropy.
 *  Returns the concatenated 32-byte scalars. */
CRYPTO_API CryptoStatus cipherbird_bbs_finalize_nym_secrets(
    const uint8_t* const* prover_nyms, const size_t* nym_lens, size_t nym_count,
    const uint8_t* signer_nym_entropy, size_t entropy_len,
    CryptoBuffer* out);

/** Deterministic pseudonym for a context from the nym_secrets. Returns a
 *  compressed G1 point (48 B). */
CRYPTO_API CryptoStatus cipherbird_bbs_calculate_pseudonym(
    const uint8_t* context_id, size_t ctx_len,
    const uint8_t* const* nym_secrets, const size_t* nym_lens, size_t nym_count,
    CryptoBuffer* out);

/** Holder: generate a pseudonym-bound selective-disclosure proof. Returns the
 *  proof; the pseudonym (48 B) via the out-param. disclosed_*_indexes select the
 *  revealed signer / committed messages (each list 0-based into its own vector).
 *  The secret prover blind and every nym secret must be 32 bytes, at least one
 *  nym secret is required, and an index out of range, a repeated index or a
 *  signature that does not decode is an error. */
CRYPTO_API CryptoStatus cipherbird_bbs_proof_gen_with_pseudonym(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* context_id, size_t ctx_len,
    const uint8_t* const* signer_msgs, const size_t* signer_lens, size_t signer_count,
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* secret_prover_blind, size_t spb_len,
    const uint8_t* const* nym_secrets, const size_t* nym_lens, size_t nym_count,
    const uint64_t* disclosed_signer_indexes, size_t disclosed_signer_count,
    const uint64_t* disclosed_committed_indexes, size_t disclosed_committed_count,
    CryptoBuffer* pseudonym_out,
    CryptoBuffer* out);

/** Verifier: check a pseudonym-bound proof. `disclosed_msgs`/`disclosed_indexes`
 *  are the COMBINED signer+committed disclosures (committed index j passed as
 *  j + L + 1). CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_bbs_proof_verify_with_pseudonym(
    const uint8_t* pk, size_t pk_len, const uint8_t* proof, size_t proof_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* context_id, size_t ctx_len, const uint8_t* pseudonym, size_t nym_len,
    uint64_t L, uint64_t length_nym_vector,
    const uint8_t* const* disclosed_msgs, const size_t* disclosed_lens, size_t disclosed_count,
    const uint64_t* disclosed_indexes, size_t indexes_count);

/* Standalone blind issuance (draft-irtf-cfrg-bbs-blind-signatures-02, no
 * pseudonyms). The blind-interface ciphersuite is applied internally. The holder
 * commits to committed_msgs (which the signer never learns), the signer blind-
 * signs over the commitment + its own messages, and the holder verifies with the
 * secret_prover_blind it kept. secret_prover_blind is a 32-byte big-endian
 * scalar. */

/* Commit to committed_msgs, giving commitment_with_proof (return value) +
 * secret_prover_blind (out-param, 32 bytes). */
CRYPTO_API CryptoStatus cipherbird_bbs_blind_commit(
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    CryptoBuffer* secret_prover_blind,
    CryptoBuffer* out);

/* Blind-sign over the commitment_with_proof + signer messages, giving an 80-byte
 * signature. No pseudonym / nym entropy. The commitment's proof of knowledge
 * is verified first; a malformed or forged commitment, or a key of the wrong
 * size, returns an error and signs nothing. */
CRYPTO_API CryptoStatus cipherbird_bbs_blind_sign(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* commitment_with_proof, size_t commit_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    CryptoBuffer* out);

/* Verify a blind signature over signer messages + committed_msgs using the
 * secret_prover_blind. CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not. */
CRYPTO_API CryptoStatus cipherbird_bbs_verify_blind_sign(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* secret_prover_blind, size_t spb_len);

/* Canonical BLS12-381 scalar helpers for the pseudonym / blind-issuance API.
 * Both return a 32-byte big-endian value strictly less than the scalar-field
 * order r, feed them directly as prover_nyms / signer_nym_entropy / nym_secrets
 * (a raw 32-byte value exceeds r ~55% of the time and silently breaks the
 * round-trip). Same conventions as the rest of cipherbird_bbs_*: malloc'd, freed
 * via cipherbird_buffer_free, status on failure, require blst. */

/* Deterministically map (msg, dst) to a canonical scalar in [0, r): the BBS
 * hash_to_scalar primitive. Suitable for a stable per-holder nym seed
 * (nym_seed = hash_to_scalar(member_secret, dst)). */
CRYPTO_API CryptoStatus cipherbird_bbs_hash_to_scalar(
    const uint8_t* msg, size_t msg_len, const uint8_t* dst, size_t dst_len,
    CryptoBuffer* out);

/* A fresh cryptographically-random canonical scalar in [0, r). */
CRYPTO_API CryptoStatus cipherbird_bbs_random_scalar(CryptoBuffer* out);

/* OPRF: Oblivious Pseudorandom Function (RFC 9497, ristretto255-SHA-512) A
 * two-party PRF: the client blinds its input, the server evaluates under its
 * key without seeing the input, the client unblinds to the PRF output.
 * Building block for Privacy Pass, PSI, password hardening, OPAQUE.
 * Elements/scalars are 32 B; the PRF output is 64 B. libsodium only. */

/** OPRF key pair from a seed (+ optional info). pk 32 B, sk 32 B. */
CRYPTO_API CryptoStatus cipherbird_oprf_derive_keypair(
    const uint8_t* seed, size_t seed_len, const uint8_t* info, size_t info_len,
    CryptoKeyPair* out);

/** Client Blind output: the secret blind + the blinded element to send. */
typedef struct {
    CryptoBuffer blind;            /**< 32 B secret scalar (keep for finalize) */
    CryptoBuffer blinded_element;  /**< 32 B, send to the server */
} CryptoOprfBlind;

/** Free a CryptoOprfBlind (zeroises the blind). */
CRYPTO_API void cipherbird_oprf_blind_free(CryptoOprfBlind* b);

/** Client: blind an input with a fresh random scalar. */
CRYPTO_API CryptoStatus cipherbird_oprf_blind(const uint8_t* input, size_t input_len, CryptoOprfBlind* out);

/** Deterministic blind with a caller-supplied 32-byte scalar (test vectors). */
CRYPTO_API CryptoStatus cipherbird_oprf_blind_with_scalar(
    const uint8_t* input, size_t input_len, const uint8_t* blind, size_t blind_len,
    CryptoOprfBlind* out);

/** Server: evaluate a blinded element under the secret key, giving the evaluated element. */
CRYPTO_API CryptoStatus cipherbird_oprf_blind_evaluate(
    const uint8_t* sk, size_t sk_len, const uint8_t* blinded_element, size_t be_len,
    CryptoBuffer* out);

/** Client: unblind the evaluated element into the 64-byte PRF output. */
CRYPTO_API CryptoStatus cipherbird_oprf_finalize(
    const uint8_t* input, size_t input_len, const uint8_t* blind, size_t blind_len,
    const uint8_t* evaluated_element, size_t ee_len,
    CryptoBuffer* out);

/** Server one-shot: compute the PRF output directly from the key + input. */
CRYPTO_API CryptoStatus cipherbird_oprf_evaluate(
    const uint8_t* sk, size_t sk_len, const uint8_t* input, size_t input_len,
    CryptoBuffer* out);

/* OPAQUE: asymmetric PAKE (draft-irtf-cfrg-opaque, OPAQUE-3DH,
 * ristretto255-SHA-512). A client and server agree on a session key from a
 * password that never leaves the client and is never stored server-side. Two
 * phases: registration, then a 3DH login. Optional identity strings pass
 * NULL/0 to default to the public keys. libsodium only. Uses the OPRF above. */

/** Registration record (upload to server) + export_key. */
typedef struct {
    CryptoBuffer record;      /**< 192 B, store on the server */
    CryptoBuffer export_key;  /**< 64 B, client-side derived key */
} CryptoOpaqueRecord;
CRYPTO_API void cipherbird_opaque_record_free(CryptoOpaqueRecord* r);

/** Client login message 1 + opaque client state (feed to client_finish). */
typedef struct {
    CryptoBuffer ke1;          /**< 96 B, send to server */
    CryptoBuffer client_state; /**< opaque; keep for client_finish */
} CryptoOpaqueKe1;
CRYPTO_API void cipherbird_opaque_ke1_free(CryptoOpaqueKe1* k);

/** Server login message 2 + opaque server state (feed to server_finish). */
typedef struct {
    CryptoBuffer ke2;          /**< 320 B, send to client */
    CryptoBuffer server_state; /**< opaque; keep for server_finish */
} CryptoOpaqueKe2;
CRYPTO_API void cipherbird_opaque_ke2_free(CryptoOpaqueKe2* k);

/** Client login message 3 + the agreed session key + export_key. */
typedef struct {
    CryptoBuffer ke3;          /**< 64 B, send to server */
    CryptoBuffer session_key;  /**< 64 B, the shared session key */
    CryptoBuffer export_key;   /**< 64 B */
} CryptoOpaqueKe3;
CRYPTO_API void cipherbird_opaque_ke3_free(CryptoOpaqueKe3* k);

/** Client registration step 1: blind the password. Returns {blind, request}
 *  in a CryptoOprfBlind (send blinded_element as the request; keep blind). */
CRYPTO_API CryptoStatus cipherbird_opaque_registration_request(
    const uint8_t* password, size_t password_len,
    CryptoOprfBlind* out);

/** Server registration step: returns the 64-byte registration response. */
CRYPTO_API CryptoStatus cipherbird_opaque_registration_response(
    const uint8_t* request, size_t request_len, const uint8_t* server_public_key, size_t spk_len,
    const uint8_t* credential_identifier, size_t ci_len, const uint8_t* oprf_seed, size_t seed_len,
    CryptoBuffer* out);

/** Client registration step 2: returns record + export_key. */
CRYPTO_API CryptoStatus cipherbird_opaque_finalize_request(
    const uint8_t* password, size_t password_len, const uint8_t* blind, size_t blind_len,
    const uint8_t* response, size_t response_len,
    const uint8_t* server_identity, size_t sid_len, const uint8_t* client_identity, size_t cid_len,
    CryptoOpaqueRecord* out);

/** Client login step 1: returns KE1 + client_state. */
CRYPTO_API CryptoStatus cipherbird_opaque_client_init(const uint8_t* password, size_t password_len, CryptoOpaqueKe1* out);

/** Server login step 1: returns KE2 + server_state. */
CRYPTO_API CryptoStatus cipherbird_opaque_server_respond(
    const uint8_t* context, size_t context_len,
    const uint8_t* server_private_key, size_t sk_len, const uint8_t* server_public_key, size_t pk_len,
    const uint8_t* record, size_t record_len, const uint8_t* credential_identifier, size_t ci_len,
    const uint8_t* oprf_seed, size_t seed_len, const uint8_t* ke1, size_t ke1_len,
    const uint8_t* server_identity, size_t sid_len, const uint8_t* client_identity, size_t cid_len,
    CryptoOpaqueKe2* out);

/** Client login step 2: authenticate the server; returns KE3 + session_key + export_key. */
CRYPTO_API CryptoStatus cipherbird_opaque_client_finish(
    const uint8_t* client_state, size_t cs_len, const uint8_t* ke2, size_t ke2_len,
    const uint8_t* context, size_t context_len,
    const uint8_t* server_identity, size_t sid_len, const uint8_t* client_identity, size_t cid_len,
    CryptoOpaqueKe3* out);

/** Server login step 2: verify KE3; returns the session key (error on auth failure). */
CRYPTO_API CryptoStatus cipherbird_opaque_server_finish(
    const uint8_t* server_state, size_t ss_len, const uint8_t* ke3, size_t ke3_len,
    CryptoBuffer* out);

/* EVM / Bitcoin interop: Keccak-256, RIPEMD-160, secp256k1 ECDSA secp256k1
 * functions require CIPHERBIRD_HAS_SECP256K1 (libsecp256k1 w/ recovery
 * module). When disabled they return CIPHERBIRD_E_UNAVAILABLE rather than
 * vanishing from the ABI. */

/** Keccak-256, ORIGINAL Keccak padding (Ethereum). 32-byte output.
 *  NOT NIST SHA3-256 (different padding, different digest). */
CRYPTO_API CryptoStatus cipherbird_keccak256(const uint8_t* msg, size_t msg_len, CryptoBuffer* out);

/** RIPEMD-160. 20-byte output. Bitcoin HASH160(x) = ripemd160(sha256(x)). */
CRYPTO_API CryptoStatus cipherbird_ripemd160(const uint8_t* msg, size_t msg_len, CryptoBuffer* out);

/** secp256k1 keypair. sk = 32 bytes; pk = 65 bytes uncompressed (0x04 || X || Y). */
CRYPTO_API CryptoStatus cipherbird_secp256k1_keygen(CryptoKeyPair* out);

/** Derive the public key from a 32-byte secret key.
 *  compressed: 1 gives 33 bytes (0x02/0x03 || X), 0 gives 65 bytes (0x04 || X || Y). */
CRYPTO_API CryptoStatus cipherbird_secp256k1_pubkey(
    const uint8_t* secret_key, size_t sk_len, int compressed,
    CryptoBuffer* out);

/** Sign a 32-byte digest. RFC6979 deterministic nonce, low-S normalized.
 *  Returns 65 bytes: r(32) || s(32) || recovery_id(1, value 0..3). */
CRYPTO_API CryptoStatus cipherbird_secp256k1_sign(
    const uint8_t* digest32, const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);

/** Verify. sig is 64 bytes (r || s); pk is 33 or 65 bytes. Low-S enforced.
 *  CIPHERBIRD_OK if valid, CIPHERBIRD_E_VERIFY if not; a public key of any
 *  other length is CIPHERBIRD_E_ARGUMENT. */
CRYPTO_API CryptoStatus cipherbird_secp256k1_verify(
    const uint8_t* digest32,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len);

/** Recover the public key (65-byte uncompressed) from a 32-byte digest and a
 *  65-byte recoverable signature (r || s || recovery_id). Ethereum ecrecover. */
CRYPTO_API CryptoStatus cipherbird_secp256k1_recover(
    const uint8_t* digest32, const uint8_t* sig65,
    CryptoBuffer* out);

/* P-256 (secp256r1) ECDSA with SHA-256: ES256
 *   The JWS ES256 signature (RFC 7518), the one Apple push authenticates a
 *   provider with. Present in the full and bank profiles; every curve
 *   operation runs in OpenSSL libcrypto. The functions never vanish from
 *   the ABI: where libcrypto is absent or was configured without EC (the
 *   trimmed libcrypto of the mobile and web engines), cipherbird_p256_available
 *   returns 0 and each call returns CIPHERBIRD_E_UNAVAILABLE. The fips
 *   profile keeps its own cipherbird_fips_p256_* functions (DER signatures,
 *   inside the validated module) and does not carry these.
 *
 *   secret key  32 bytes, the scalar d big-endian, 1 <= d < n
 *   public key  65 bytes, the uncompressed point 0x04 || X || Y
 *   signature   64 bytes, r || s big-endian (IEEE P1363, the JWS form)
 *
 *   Nonces are deterministic (RFC 6979) with OpenSSL 3.2 and later, so
 *   signing draws no randomness; cipherbird_p256_available returns 2 in that
 *   case and 1 when the nonce is libcrypto's hedged random one. High-s
 *   signatures are produced and accepted, as FIPS 186-5 and JWS allow: a
 *   signature is malleable and must not serve as a unique identifier. */
#define CIPHERBIRD_P256_SECRET_KEY_BYTES 32
#define CIPHERBIRD_P256_PUBLIC_KEY_BYTES 65
#define CIPHERBIRD_P256_SIGNATURE_BYTES  64
#define CIPHERBIRD_P256_MAX_PKCS8_BYTES  4096

/** 0 when P-256 is not in this build, 1 when it is, 2 when it is and nonces
 *  are deterministic (RFC 6979). */
CRYPTO_API int cipherbird_p256_available(void);

/** A fresh key pair: secret_key 32 bytes, public_key 65 bytes.
 *  CIPHERBIRD_E_UNAVAILABLE when P-256 is not in this build. */
CRYPTO_API CryptoStatus cipherbird_p256_keygen(CryptoKeyPair* out);

/** The 65-byte public key of a 32-byte secret key; an error for a length
 *  other than 32 or a scalar outside 1..n-1. */
CRYPTO_API CryptoStatus cipherbird_p256_public_key(const uint8_t* secret_key, size_t sk_len, CryptoBuffer* out);

/** ECDSA over SHA-256(message): 64 bytes, r || s. message may be NULL only
 *  with a zero length. */
CRYPTO_API CryptoStatus cipherbird_p256_sign(
    const uint8_t* secret_key, size_t sk_len, const uint8_t* message, size_t msg_len,
    CryptoBuffer* out);

/** CIPHERBIRD_OK when signature (64 bytes, r || s, each in 1..n-1) verifies
 *  over SHA-256(message) under public_key (65 bytes, uncompressed, on the
 *  curve); CIPHERBIRD_E_VERIFY for anything else, a wrong signature length
 *  or an off-curve key included. A public key that is not 65 bytes is
 *  CIPHERBIRD_E_ARGUMENT. */
CRYPTO_API CryptoStatus cipherbird_p256_verify(
    const uint8_t* public_key, size_t pk_len, const uint8_t* message, size_t msg_len,
    const uint8_t* signature, size_t sig_len);

/** Imports an unencrypted PKCS#8 private key (RFC 5208 PrivateKeyInfo around
 *  an RFC 5915 ECPrivateKey), DER. Returns 97 bytes: the secret key (32)
 *  followed by its public key (65), which is derived from the scalar. The
 *  parse is strict: trailing bytes, a version other than 0, an algorithm
 *  other than id-ecPublicKey, a curve other than prime256v1, attributes, an
 *  encrypted PKCS#8, a scalar not exactly 32 bytes or outside 1..n-1, an
 *  embedded public key that is not the uncompressed point of that scalar,
 *  and any indefinite or non-minimal length are all errors. Input is capped
 *  at CIPHERBIRD_P256_MAX_PKCS8_BYTES. Wipe the result when done. */
CRYPTO_API CryptoStatus cipherbird_p256_import_pkcs8_der(const uint8_t* der, size_t der_len, CryptoBuffer* out);

/** cipherbird_p256_import_pkcs8_der on one PEM block labelled PRIVATE KEY
 *  (the .p8 file Apple issues). Only whitespace may surround the block and
 *  the body is padded base64; ENCRYPTED PRIVATE KEY and EC PRIVATE KEY
 *  blocks are refused by name. pem need not be NUL-terminated. */
CRYPTO_API CryptoStatus cipherbird_p256_import_pkcs8_pem(const uint8_t* pem, size_t pem_len, CryptoBuffer* out);

/* Steganography: hide data inside media files */

/** Embed raw bytes into a media file. Format auto-detected from extension. */
CRYPTO_API CryptoStatus cipherbird_stego_embed(
    const char* cover_path,
    const uint8_t* payload, size_t payload_len,
    const char* output_path);

/** Extract raw bytes from a stego media file. */
CRYPTO_API CryptoStatus cipherbird_stego_extract(const char* stego_path, CryptoBuffer* out);

/** Get the steganographic capacity of a cover file (in bytes): the largest
 *  payload cipherbird_stego_embed accepts for it. Reported for PPM, BMP, PNG,
 *  GIF, JPEG, WAV, MP3 and CRVF, and a nominal figure for MP4; 0 for FLAC and
 *  AVI. A file that cannot be read is CIPHERBIRD_E_IO, one that is truncated
 *  or malformed CIPHERBIRD_E_FORMAT. */
CRYPTO_API CryptoStatus cipherbird_stego_capacity(const char* cover_path, size_t* out_capacity);

/* Keyed steganography (whitened, no 'CSTG' signature)
 * A non-empty key whitens the embedded stream for EVERY carrier format and, for
 * the .ppm/DCT path, additionally permutes carrier slots. The SAME key must be
 * supplied to extract. The payload should still be encrypted, the key governs
 * concealment, not confidentiality. */

/** Embed with key-derived whitening (+ permutation on .ppm). */
CRYPTO_API CryptoStatus cipherbird_stego_embed_keyed(
    const char* cover_path,
    const uint8_t* payload, size_t payload_len,
    const char* output_path,
    const uint8_t* key, size_t key_len);

/** Extract a keyed-embedded payload. Wrong key gives an error (CRC fast-fail). */
CRYPTO_API CryptoStatus cipherbird_stego_extract_keyed(
    const char* stego_path,
    const uint8_t* key, size_t key_len,
    CryptoBuffer* out);

/* Always-encrypt stego (AEAD-then-hide)
 * One master key derives domain-separated XChaCha20-Poly1305 (confidentiality +
 * integrity) + whitening + permutation. The payload is never placed in the
 * carrier as cleartext. .ppm carrier. */

/** AEAD-seal then hide the ciphertext. */
CRYPTO_API CryptoStatus cipherbird_stego_embed_encrypted(
    const char* cover_path,
    const uint8_t* plaintext, size_t pt_len,
    const char* output_path,
    const uint8_t* master_key, size_t key_len);

/** Extract + AEAD-open. Wrong key or tamper gives an error. */
CRYPTO_API CryptoStatus cipherbird_stego_extract_decrypt(
    const char* stego_path,
    const uint8_t* master_key, size_t key_len,
    CryptoBuffer* out);

/* PhysicalSeal: two-factor "the photo is the key"
 * A key-media file (conditioned via deterministic MediaEntropy) seeds an AEAD
 * key and a stego key; the plaintext is sealed and hidden in a SEPARATE cover
 * carrier. Both files are required to recover the message. */

/** Seal `plaintext` (binds `aad`) using `key_media`, hiding it in `cover`. */
CRYPTO_API CryptoStatus cipherbird_physical_seal(
    const char* key_media_path,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const char* cover_path,
    const char* output_path);

/** Recover: reconstruct keys from `key_media`, extract from `stego`, open. */
CRYPTO_API CryptoStatus cipherbird_physical_open(
    const char* key_media_path,
    const uint8_t* aad, size_t aad_len,
    const char* stego_path,
    CryptoBuffer* out);

/** cipherbird_physical_seal with the key media and the cover held in memory;
 *  `cover_format` is the cover's MediaFormat wire value. Returns the
 *  carrier. */
CRYPTO_API CryptoStatus cipherbird_physical_seal_bytes(
    const uint8_t* key_media, size_t media_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out);

/** cipherbird_physical_open with the key media and the carrier in memory. */
CRYPTO_API CryptoStatus cipherbird_physical_open_bytes(
    const uint8_t* key_media, size_t media_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format,
    CryptoBuffer* out);

/* Forward error correction (stego robustness knob)
 * scheme: one of the CIPHERBIRD_FEC_* constants; any other value is an
 * error. Trades capacity for recovery from bounded bit errors. Classic codes. */
#define CIPHERBIRD_FEC_NONE         0
#define CIPHERBIRD_FEC_REPETITION_3 1
#define CIPHERBIRD_FEC_REPETITION_5 2
#define CIPHERBIRD_FEC_HAMMING_7_4  3

/** FEC-encode `data` under `scheme`. */
CRYPTO_API CryptoStatus cipherbird_fec_encode(
    const uint8_t* data, size_t len, int scheme,
    CryptoBuffer* out);

/** FEC-decode `original_len` bytes from `data`, correcting within the scheme's
 *  bound (Repetition-3: 1 flip per 3-bit group, Repetition-5: 2 per 5-bit
 *  group, Hamming(7,4): 1 per 7-bit block). Errs only if `data` is too short.
 *
 *  WARNING: past the bound this returns success with WRONG bytes and no error.
 *  These are perfect codes: every received group decodes to some codeword, so
 *  too many flips are indistinguishable from a correctable error on another
 *  codeword and cannot be detected by any decoder. Never treat a successful
 *  decode as proof the bytes are right; carry a MAC or AEAD tag inside the
 *  payload and verify it after decoding. */
CRYPTO_API CryptoStatus cipherbird_fec_decode(
    const uint8_t* data, size_t len, int scheme, size_t original_len,
    CryptoBuffer* out);

/* Carrier analysis: validity, tamper, hidden-data (heuristic)
 * Honest probes; NONE is a proof. See the notes below and the C++ header. */

/** File-validity / format inspection. `format` is the MediaFormat inferred from
 *  CONTENT (magic bytes), 0xFF = unknown; `ext_matches`=1 iff it matches the
 *  file extension. Free with cipherbird_file_inspection_free. */
/*  `parses` = 1 only when the content is a recognised format AND the engine's
 *  reader accepts the whole file: PPM, BMP, PNG and GIF must hold every pixel
 *  their header declares, WAV a data chunk that fits, CRVF every frame, and
 *  JPEG and MP3 must pass the embed path's parse. FLAC, AVI and MP4 are checked
 *  by magic bytes only (`detail` says so). A recognised header over a missing
 *  body keeps `format`, reports parses = 0 and width/height 0, and `detail`
 *  names the problem. */
typedef struct {
    int      parses;       /**< 1 = recognised carrier whose body the engine can read */
    uint8_t  format;       /**< MediaFormat from content (0xFF unknown) */
    int      ext_matches;  /**< 1 = content format == extension format */
    uint64_t width;        /**< images only (0 otherwise) */
    uint64_t height;
    uint64_t file_size;
    char*    detail;       /**< human summary (heap-allocated), freed by cipherbird_file_inspection_free */
} CryptoFileInspection;

/** Free the detail string of a CryptoFileInspection. */
CRYPTO_API void cipherbird_file_inspection_free(CryptoFileInspection* r);

/** Heuristic hidden-data report. `cipherbird_payload`=1 is definitive (an UNKEYED
 *  cipherbird payload was recovered); `lsb_embedding_likelihood` is a 0..1
 *  heuristic (Westfeld-Pfitzmann LSB attack), NOT proof, false-positives on
 *  high-entropy carriers, blind to keyed/whitened & DCT payloads. `note` states
 *  the limits. Free with cipherbird_hidden_data_report_free. */
typedef struct {
    int      cipherbird_payload;         /**< 1 = an unkeyed cipherbird payload is recoverable */
    double   lsb_chi_square;            /**< raw statistic */
    double   lsb_embedding_likelihood;  /**< 0..1 heuristic */
    uint64_t samples_analysed;
    char*    note;                      /**< honesty caveat (heap-allocated) */
} CryptoHiddenDataReport;

/** Free the note string of a CryptoHiddenDataReport. */
CRYPTO_API void cipherbird_hidden_data_report_free(CryptoHiddenDataReport* r);

/** Inspect a media file's structural validity + format. */
CRYPTO_API CryptoStatus cipherbird_stego_inspect(const char* path, CryptoFileInspection* out);

/** 32-byte BLAKE2b digest of the whole file, store it, recompute later, and
 *  compare with cipherbird_secure_equal to detect ANY change (reference-based
 *  tamper detection). */
CRYPTO_API CryptoStatus cipherbird_stego_content_digest(const char* path, CryptoBuffer* out);

/** Heuristic hidden-data probe (see caveats above). */
CRYPTO_API CryptoStatus cipherbird_stego_detect_hidden(const char* path, CryptoHiddenDataReport* out);

/** Carrier formats: the MediaFormat wire values that the *_format arguments
 *  take and CryptoFileInspection.format reports. */
#define CIPHERBIRD_MEDIA_PPM     0
#define CIPHERBIRD_MEDIA_WAV     1
#define CIPHERBIRD_MEDIA_CRVF    2
#define CIPHERBIRD_MEDIA_BMP     3
#define CIPHERBIRD_MEDIA_PNG     4
#define CIPHERBIRD_MEDIA_FLAC    5
#define CIPHERBIRD_MEDIA_AVI     6
#define CIPHERBIRD_MEDIA_GIF     7
#define CIPHERBIRD_MEDIA_JPEG    8
#define CIPHERBIRD_MEDIA_MP3     9
#define CIPHERBIRD_MEDIA_MP4     10
#define CIPHERBIRD_MEDIA_UNKNOWN 0xFF

/* Steganography on bytes. Each function below is the path function of the
 * same name without the _bytes suffix, reading the carrier from memory and
 * returning the carrier it writes instead of using files, so neither the
 * cover, the payload nor the result reaches the disk. `format` is the
 * carrier's MediaFormat (the values CryptoFileInspection.format reports);
 * an unknown value is CIPHERBIRD_E_ARGUMENT. As with files, a GIF
 * cover yields a PNG carrier and a FLAC cover a WAV carrier. Free returned
 * buffers with cipherbird_buffer_free. */

CRYPTO_API CryptoStatus cipherbird_stego_embed_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* payload, size_t payload_len,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_extract_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_capacity_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    size_t* out_capacity);

CRYPTO_API CryptoStatus cipherbird_stego_embed_keyed_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* payload, size_t payload_len,
    const uint8_t* key, size_t key_len,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_extract_keyed_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    const uint8_t* key, size_t key_len,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_embed_encrypted_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* master_key, size_t key_len,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_extract_decrypt_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    const uint8_t* master_key, size_t key_len,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_inspect_bytes(
    const uint8_t* media, size_t media_len, uint8_t format,
    CryptoFileInspection* out);

CRYPTO_API CryptoStatus cipherbird_stego_content_digest_bytes(
    const uint8_t* media, size_t media_len,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_stego_detect_hidden_bytes(
    const uint8_t* media, size_t media_len, uint8_t format,
    CryptoHiddenDataReport* out);

/** NIST SP 800-90B source-health report for a media file (A1). `min_entropy_per_byte`
 *  is the Most-Common-Value lower bound (0..8); `rct_passed`/`apt_passed` are the
 *  Repetition-Count / Adaptive-Proportion local tests. A source is "healthy" when
 *  min_entropy_per_byte >= your threshold AND both tests passed. */
typedef struct {
    double   min_entropy_per_byte;
    uint64_t longest_run;
    uint64_t max_window_count;
    int      rct_passed;   /**< 1 = passed */
    int      apt_passed;   /**< 1 = passed */
} CryptoHealthReport;

/** Release a CryptoHealthReport (it owns no strings; kept for symmetry). */
CRYPTO_API void cipherbird_health_report_free(CryptoHealthReport* r);

/** Assess a media file against the SP 800-90B health tests. `max_bytes` caps the
 *  sample size; pass 0 for the default (1 MiB). Use BEFORE trusting a file as a
 *  deterministic key source. */
CRYPTO_API CryptoStatus cipherbird_entropy_assess_file_health(
    const char* path, size_t max_bytes,
    CryptoHealthReport* out);

/** The full SP 800-90B verdict with every number behind it. `floor_bits_per_byte`
 *  is the min-entropy the caller intends to claim (the plain harvests use 1.0);
 *  the two cutoffs are calibrated against it, so `rct_cutoff` = 1 + ceil(30 /
 *  floor) and a run that long fails the repetition-count test. `summary` is a
 *  human-readable explanation, one line per signal. Free with
 *  cipherbird_health_report2_free. */
typedef struct {
    double   min_entropy_per_byte; /**< min of the two estimates, 0..8 */
    double   mcv_bits_per_byte;    /**< Most-Common-Value estimate (6.3.1) */
    double   markov_bits_per_byte; /**< Markov estimate over the bit expansion (6.3.3) */
    double   floor_bits_per_byte;  /**< the claim the cutoffs are calibrated for */
    uint64_t sample_bytes;         /**< bytes the estimates and tests looked at */
    uint64_t longest_run;          /**< longest run of one identical byte */
    uint64_t rct_cutoff;           /**< a run this long fails the repetition-count test */
    uint64_t max_window_count;     /**< peak same-value count in any window */
    uint64_t apt_cutoff;           /**< a count this high fails the adaptive-proportion test */
    uint64_t apt_window;           /**< window size, 512 */
    int      rct_passed;           /**< 1 = passed */
    int      apt_passed;           /**< 1 = passed */
    char*    summary;              /**< one line per signal */
} CryptoHealthReport2;

/** Free the summary string of a CryptoHealthReport2. */
CRYPTO_API void cipherbird_health_report2_free(CryptoHealthReport2* r);

/** Assess a media file under a floor; `max_bytes` 0 means 1 MiB. */
CRYPTO_API CryptoStatus cipherbird_entropy_assess_file_health_v2(
    const char* path, size_t max_bytes, double floor_bits_per_byte,
    CryptoHealthReport2* out);

/** cipherbird_entropy_assess_file_health_v2 over bytes held in memory. */
CRYPTO_API CryptoStatus cipherbird_entropy_assess_health_bytes(
    const uint8_t* media, size_t media_len, size_t max_bytes, double floor_bits_per_byte,
    CryptoHealthReport2* out);

/* LiveEntropy: a continuous source fed by a live stream
 * Feed chunks as they arrive (camera frames, audio buffers, packets). Each
 * chunk is assessed under the policy with the repetition-count run carried
 * across chunks; a chunk that passes is credited min_entropy_per_byte * size
 * bits, one that fails is mixed in but credited nothing and the report says
 * why. Output is an SP 800-90A HMAC-DRBG seeded once `min_credited_bits`
 * (256 by default) have been earned, with an operating-system nonce, and
 * reseeded every time that much credit arrives again. Generate fails closed
 * before the first seed. Not thread-safe. */

/** What one feed did. Free with cipherbird_live_feed_report_free. */
typedef struct {
    int      accepted;             /**< 1 = credited under the policy */
    double   credited_bits;        /**< this chunk's credit */
    double   credited_bits_total;  /**< since the handle was created */
    int      ready;                /**< 1 = generate would succeed */
    double   min_entropy_per_byte; /**< this chunk's estimate */
    uint64_t longest_run;          /**< including the run carried from the previous chunk */
    uint64_t rct_cutoff;
    int      rct_passed;
    int      apt_passed;
    char*    reason;               /**< why the chunk was not credited; NULL when accepted */
} CryptoLiveFeedReport;

/** Free the reason string of a CryptoLiveFeedReport. */
CRYPTO_API void cipherbird_live_feed_report_free(CryptoLiveFeedReport* r);

/** Where the source stands. Free with cipherbird_live_status_free. */
typedef struct {
    uint64_t chunks_fed;
    uint64_t chunks_accepted;
    uint64_t chunks_rejected;
    uint64_t bytes_fed;
    uint64_t reseeds;                    /**< DRBG seedings so far */
    double   credited_bits_total;
    double   credited_bits_since_reseed;
    double   min_credited_bits;
    int      ready;
    double   last_min_entropy_per_byte;
    uint64_t last_longest_run;
    uint64_t last_rct_cutoff;
    char*    last_reason;                /**< NULL when the last chunk was credited */
} CryptoLiveStatus;

/** Free the last_reason string of a CryptoLiveStatus. */
CRYPTO_API void cipherbird_live_status_free(CryptoLiveStatus* r);

/** Create a source under a policy (floor in bits per byte, whether the
 *  repetition-count test refuses) that seeds after `min_credited_bits`
 *  (0 means 256). Free with cipherbird_live_entropy_free. */
CRYPTO_API CryptoStatus cipherbird_live_entropy_new(
    double min_bits_per_byte, int require_rct, double min_credited_bits,
    CryptoLiveEntropyHandle* out);

/** Feed one chunk from logical source `source_id`. */
CRYPTO_API CryptoStatus cipherbird_live_entropy_feed(
    CryptoLiveEntropyHandle h, const uint8_t* data, size_t len, uint8_t source_id,
    CryptoLiveFeedReport* out);

/** Draw `num_bytes` (at most 65536); errs until the first seed is earned. */
CRYPTO_API CryptoStatus cipherbird_live_entropy_generate(
    CryptoLiveEntropyHandle h, size_t num_bytes,
    CryptoBuffer* out);

CRYPTO_API CryptoStatus cipherbird_live_entropy_status(CryptoLiveEntropyHandle h, CryptoLiveStatus* out);

CRYPTO_API void cipherbird_live_entropy_free(CryptoLiveEntropyHandle h);

/* ImageFactorSeal: a shared reference image as an OPRF-gated 2nd factor
 * Two factors to open: the OPRF secret (know) AND the exact reference image
 * (have). Local one-shot mode (the oblivious remote mode stays C++-only). */

/** Seal `plaintext` (binds `aad`) under OPRF(oprf_secret_seed, reference_image),
 *  hiding the ciphertext in `cover`. */
CRYPTO_API CryptoStatus cipherbird_image_factor_seal(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const char* reference_image_path,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const char* cover_path, const char* output_path);

/** Recover: re-derive the keys from the OPRF secret + reference image, extract,
 *  AEAD-open. Wrong secret / wrong image / tamper gives an error. */
CRYPTO_API CryptoStatus cipherbird_image_factor_open(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const char* reference_image_path,
    const uint8_t* aad, size_t aad_len,
    const char* stego_path,
    CryptoBuffer* out);

/** cipherbird_image_factor_seal with the reference image and the cover held
 *  in memory; returns the carrier. */
CRYPTO_API CryptoStatus cipherbird_image_factor_seal_bytes(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const uint8_t* reference_image, size_t image_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out);

/** cipherbird_image_factor_open with the reference image and the carrier
 *  held in memory. */
CRYPTO_API CryptoStatus cipherbird_image_factor_open_bytes(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const uint8_t* reference_image, size_t image_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format,
    CryptoBuffer* out);

/* HpkeStegoSeal: keyed stego bound to an HPKE session (RFC 9180)
 * One HPKE session (DHKEM-X25519 + HKDF-SHA256 + ChaCha20-Poly1305) governs both
 * the AEAD ciphertext and the stego key (via the exporter). Get pkR/skR from
 * cipherbird_hpke_keygen / cipherbird_hpke_derive_keypair. */

/** Seal `plaintext` to recipient public key `pkR`, hiding the ciphertext in
 *  `cover`. Returns the PUBLIC KEM encapsulation `enc`, transmit it alongside
 *  the carrier (the receiver needs it). */
CRYPTO_API CryptoStatus cipherbird_hpke_stego_seal(
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const char* cover_path, const char* output_path,
    CryptoBuffer* out);

/** Recover: rebuild the session from `enc` + recipient secret `skR`, extract,
 *  AEAD-open. Only the holder of skR can. */
CRYPTO_API CryptoStatus cipherbird_hpke_stego_open(
    const uint8_t* skR, size_t skR_len,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const char* stego_path,
    CryptoBuffer* out);

/** cipherbird_hpke_stego_seal with the cover held in memory. Returns the
 *  carrier and writes the public encapsulation to *out_enc (free both with
 *  cipherbird_buffer_free); on failure *out_enc is empty. */
CRYPTO_API CryptoStatus cipherbird_hpke_stego_seal_bytes(
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out_enc,
    CryptoBuffer* out);

/** cipherbird_hpke_stego_open with the carrier held in memory. */
CRYPTO_API CryptoStatus cipherbird_hpke_stego_open_bytes(
    const uint8_t* skR, size_t skR_len,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format,
    CryptoBuffer* out);

/* HMAC-DRBG (SP 800-90A): stateful accumulator/beacon
 * Instantiate once from >= 32 bytes of entropy, then pull a forward-secure
 * keystream. Free the handle with cipherbird_drbg_free. */

/** Instantiate from entropy (>=32 B) + optional nonce + optional personalization.
 *  The handle goes to *out. */
CRYPTO_API CryptoStatus cipherbird_drbg_instantiate(
    const uint8_t* entropy, size_t entropy_len,
    const uint8_t* nonce, size_t nonce_len,
    const uint8_t* personalization, size_t perso_len,
    CryptoDrbgHandle* out);

/** Generate `num_bytes` (<= 65536) pseudo-random bytes, optional additional input. */
CRYPTO_API CryptoStatus cipherbird_drbg_generate(
    CryptoDrbgHandle h, size_t num_bytes,
    const uint8_t* additional, size_t additional_len,
    CryptoBuffer* out);

/** Reseed with fresh entropy (>= 32 B, the same floor as instantiate) + optional
 *  additional input. Shorter entropy is refused and the state is left unchanged. */
CRYPTO_API CryptoStatus cipherbird_drbg_reseed(
    CryptoDrbgHandle h,
    const uint8_t* entropy, size_t entropy_len,
    const uint8_t* additional, size_t additional_len);

/** Free a DRBG handle. */
CRYPTO_API void cipherbird_drbg_free(CryptoDrbgHandle h);

/* Fortuna-style entropy pool: stateful accumulator
 * Add entropy events from many sources; generate() reseeds automatically once
 * pool 0 fills, then yields a forward-secret ChaCha20 keystream. */

/** Create a new (unseeded) pool. Free with cipherbird_fortuna_free. */
CRYPTO_API CryptoStatus cipherbird_fortuna_new(CryptoFortunaHandle* out);

/** Add an entropy event from logical source `source_id`. */
CRYPTO_API CryptoStatus cipherbird_fortuna_add_entropy(
    CryptoFortunaHandle h, uint8_t source_id, const uint8_t* data, size_t len);

/** Generate `num_bytes`. Errors if the pool has never been seeded. */
CRYPTO_API CryptoStatus cipherbird_fortuna_generate(
    CryptoFortunaHandle h, size_t num_bytes,
    CryptoBuffer* out);

/** Force a reseed now (folds in the catch-up-scheduled pools). */
CRYPTO_API CryptoStatus cipherbird_fortuna_reseed(CryptoFortunaHandle h);

/** Number of reseeds so far (0 = never seeded). */
CRYPTO_API uint64_t cipherbird_fortuna_reseed_count(CryptoFortunaHandle h);

/** Free a Fortuna handle. */
CRYPTO_API void cipherbird_fortuna_free(CryptoFortunaHandle h);

/* Keyring: envelope encryption with key-slots
 *
 * One random master key (which you then use with the vault) is wrapped in one
 * or more slots. Each slot unlocks the master key via a different factor:
 *   - device slot:     a 32-byte key from secure hardware (Enclave/Keystore)
 *   - passphrase slot: an Argon2id-hardened passphrase (cross-device path)
 * Default = 1 device slot; add a passphrase slot to enable cross-device. */

/** Create a keyring with a fresh random master key (unlocked, no slots). */
CRYPTO_API CryptoStatus cipherbird_keyring_create(CryptoKeyringHandle* out);

/** Add a device slot from a >=32-byte hardware factor key. */
CRYPTO_API CryptoStatus cipherbird_keyring_add_device_slot(
    CryptoKeyringHandle kr, const uint8_t* factor_key, size_t len);

/** Add a passphrase slot. kdf_preset: CIPHERBIRD_KDF_INTERACTIVE or
 *  CIPHERBIRD_KDF_SENSITIVE; CIPHERBIRD_KDF_WITHOUT_ARGON2 and unknown presets
 *  are CIPHERBIRD_E_ARGUMENT. */
CRYPTO_API CryptoStatus cipherbird_keyring_add_passphrase_slot(
    CryptoKeyringHandle kr, const char* passphrase, int kdf_preset);

/** Number of slots. */
CRYPTO_API size_t cipherbird_keyring_slot_count(CryptoKeyringHandle kr);

/** Revoke a slot by index; CIPHERBIRD_E_ARGUMENT for a bad index.
 *  Works on a locked keyring with no unlock factor, by design: the envelope is
 *  an unsigned list of independently sealed slots, so anyone who can write the
 *  stored blob can drop a slot anyway. Removal never reveals the master key or
 *  adds a way in; removing the last slot makes the master key unrecoverable.
 *  Protect the stored envelope (and unlock first in your own flow) when
 *  revocation must be an authorised act. */
CRYPTO_API CryptoStatus cipherbird_keyring_remove_slot(CryptoKeyringHandle kr, size_t index);

/** Serialise the envelope blob (no plaintext key). Caller frees the buffer. */
CRYPTO_API CryptoStatus cipherbird_keyring_serialise(CryptoKeyringHandle kr, CryptoBuffer* out);

/** Parse an envelope blob into a new (locked) handle in *out. */
CRYPTO_API CryptoStatus cipherbird_keyring_deserialise(
    const uint8_t* blob, size_t len,
    CryptoKeyringHandle* out);

/** Unlock with a device factor key. Returns the 32-byte master key (caller frees). */
CRYPTO_API CryptoStatus cipherbird_keyring_unlock_with_device(
    CryptoKeyringHandle kr, const uint8_t* factor_key, size_t len,
    CryptoBuffer* out);

/** Hardware slots: a platform key module (Secure Enclave, Android Keystore)
 *  wraps the slot's 32-byte factor; the keyring never sees the module key.
 *  Add: call add_hardware_slot with the module key's identifier, hand the
 *  returned factor to the module to wrap, store the result with
 *  set_hardware_blob, then free the factor. Unlock: read the slot with
 *  hardware_slot, have the module unwrap the blob, pass the factor to
 *  unlock_with_hardware. Envelopes with a hardware slot carry version 2;
 *  older parsers refuse them. */

/** Add a hardware slot named by `key_id` (1..255 bytes). Returns the fresh
 *  32-byte factor for the module to wrap (caller frees, which wipes it). */
CRYPTO_API CryptoStatus cipherbird_keyring_add_hardware_slot(
    CryptoKeyringHandle kr, const uint8_t* key_id, size_t key_id_len,
    CryptoBuffer* out);

/** Store the module-wrapped factor (1..4096 bytes) for the hardware slot at
 *  `index`. */
CRYPTO_API CryptoStatus cipherbird_keyring_set_hardware_blob(
    CryptoKeyringHandle kr, size_t index, const uint8_t* blob, size_t blob_len);

#define CIPHERBIRD_SLOT_PASSPHRASE 0
#define CIPHERBIRD_SLOT_DEVICE     1
#define CIPHERBIRD_SLOT_HARDWARE   2

/** Slot type at `index`, a CIPHERBIRD_SLOT_* value, in *out_type;
 *  CIPHERBIRD_E_ARGUMENT for a bad index. */
CRYPTO_API CryptoStatus cipherbird_keyring_slot_type(CryptoKeyringHandle kr, size_t index, int* out_type);

/** Key id and module-wrapped factor of the hardware slot at `index`. Both
 *  outputs are caller-freed buffers. */
CRYPTO_API CryptoStatus cipherbird_keyring_hardware_slot(
    CryptoKeyringHandle kr, size_t index, CryptoBuffer* out_key_id, CryptoBuffer* out_blob);

/** Unlock the hardware slot at `index` with the factor the module unwrapped.
 *  Returns the 32-byte master key (caller frees). */
CRYPTO_API CryptoStatus cipherbird_keyring_unlock_with_hardware(
    CryptoKeyringHandle kr, size_t index, const uint8_t* factor, size_t factor_len,
    CryptoBuffer* out);

/** Unlock with a passphrase. Returns the 32-byte master key (caller frees). */
CRYPTO_API CryptoStatus cipherbird_keyring_unlock_with_passphrase(
    CryptoKeyringHandle kr, const char* passphrase,
    CryptoBuffer* out);

/** Destroy a keyring handle. */
CRYPTO_API void cipherbird_keyring_free(CryptoKeyringHandle kr);

/* Standards-track KEMs and the v2 envelopes (assessment r2: M4, M5, M6)
 * Available in the full and bank profiles. In the fips profile every call
 * here fails with "not available in this build profile". */

/* X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519 with the
 * draft's combiner. Public key 1216 B, secret key 32 B (the seed),
 * ciphertext 1120 B, shared secret 32 B. */
CRYPTO_API CryptoStatus cipherbird_xwing_keygen(CryptoKeyPair* out);
/** Deterministic X-Wing key pair from a 32-byte seed. Any other seed length
 *  is CIPHERBIRD_E_ARGUMENT and leaves *out zeroed. */
CRYPTO_API CryptoStatus cipherbird_xwing_keypair_from_seed(const uint8_t* seed, size_t seed_len, CryptoKeyPair* out);
CRYPTO_API CryptoStatus cipherbird_xwing_encapsulate(
    const uint8_t* public_key, size_t pk_len,
    CryptoKemEncapsResult* out);
CRYPTO_API CryptoStatus cipherbird_xwing_decapsulate(
    const uint8_t* ciphertext, size_t ct_len, const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out);

/* HPKE with a selectable KEM. kem is the IANA HPKE KEM id:
 *   0x0020 DHKEM(X25519, HKDF-SHA256)   pk 32, sk 32, enc 32, all four modes
 *   0x0041 ML-KEM-768                   pk 1184, sk 64 (seed), enc 1088, base and psk
 *   0x647A X-Wing                       pk 1216, sk 32 (seed), enc 1120, base and psk
 * The kdf, aead, mode and remaining arguments follow cipherbird_hpke_setup_s /
 * cipherbird_hpke_setup_r (out_enc is required); the context in *out works with cipherbird_hpke_seal,
 * cipherbird_hpke_open, cipherbird_hpke_export and cipherbird_hpke_context_free. */
#define CIPHERBIRD_HPKE_KEM_X25519     0x0020
#define CIPHERBIRD_HPKE_KEM_ML_KEM_768 0x0041
#define CIPHERBIRD_HPKE_KEM_XWING      0x647A
CRYPTO_API int cipherbird_hpke_kem_available(int kem);
CRYPTO_API CryptoStatus cipherbird_hpke_keygen_kem(int kem, CryptoKeyPair* out);
CRYPTO_API CryptoStatus cipherbird_hpke_derive_keypair_kem(int kem, const uint8_t* ikm, size_t ikm_len, CryptoKeyPair* out);
CRYPTO_API CryptoStatus cipherbird_hpke_setup_s_kem(
    int kem, int kdf, int aead, int mode,
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* skS, size_t skS_len,
    CryptoBuffer* out_enc,
    CryptoHpkeContext* out);
CRYPTO_API CryptoStatus cipherbird_hpke_setup_r_kem(
    int kem, int kdf, int aead, int mode,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* skR, size_t skR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* pkS, size_t pkS_len,
    CryptoHpkeContext* out);

/* Suite v2 ("CSV2"): signed sealed envelopes whose Ed25519 + ML-DSA-65
 * signature binds the recipient KEM public key, the KEM ciphertext and the
 * AAD together with the plaintext, so a signed message cannot be re-sealed to
 * another recipient. Suite ids: */
#define CIPHERBIRD_SUITE2_XWING_SIG  0x11  /* X-Wing (default, every profile) */
#define CIPHERBIRD_SUITE2_HYBRID_SIG 0x12  /* library-native X25519 + ML-KEM-768 combiner, full profile only */
CRYPTO_API CryptoStatus cipherbird_suite2_seal(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t rpk_len,
    const uint8_t* signer_sig_secret, size_t ssk_len,
    const uint8_t* aad, size_t aad_len, int suite,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_suite2_open(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_kem_secret, size_t rsk_len,
    const uint8_t* recipient_kem_public, size_t rpk_len,
    const uint8_t* signer_sig_public, size_t spk_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
/** The suite id of a v2 envelope in *out_suite; CIPHERBIRD_E_FORMAT when
 *  it is not one. */
CRYPTO_API CryptoStatus cipherbird_suite2_suite_of(const uint8_t* envelope, size_t env_len, int* out_suite);

/* Session v2 ("RTC2"): the forward-secret ratchet over X-Wing with an
 * authenticated handshake. The responder's prekey is signed by its identity
 * (Ed25519 + ML-DSA-65, cipherbird_hybrid_sig_keygen); the initiator proves its
 * own identity in the handshake and the responder accepts only the identity
 * it expects. Pin that identity through a directory, a certificate or a prior
 * session; the library verifies, it does not decide who to trust. */
/** Responder: public_key is the signed prekey bundle to publish, secret_key
 *  the 32-byte X-Wing seed to keep until the handshake arrives. */
/** Opaque Session v2 handle; free it with cipherbird_session2_free. */
typedef struct cipherbird_session2_s* CryptoSession2;
CRYPTO_API CryptoStatus cipherbird_session2_generate_prekey(
    const uint8_t* responder_sig_secret, size_t ssk_len,
    CryptoKeyPair* out);
/** The X-Wing public key inside a bundle, after its signature verified. */
CRYPTO_API CryptoStatus cipherbird_session2_verify_prekey(
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    CryptoBuffer* out);
/** Initiator: verify the bundle, key to it, and sign the handshake. The
 *  returned handle's cipherbird_session2_handshake() goes to the responder. */
CRYPTO_API CryptoStatus cipherbird_session2_initiate(
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    const uint8_t* initiator_sig_public, size_t ipk_len,
    const uint8_t* initiator_sig_secret, size_t isk_len,
    CryptoSession2* out);
CRYPTO_API CryptoStatus cipherbird_session2_handshake(CryptoSession2 h, CryptoBuffer* out);
/** The initiator identity a handshake claims, before any verification. Use it
 *  to look up the expected identity, never to trust it. */
CRYPTO_API CryptoStatus cipherbird_session2_claimed_initiator(
    const uint8_t* handshake, size_t hs_len,
    CryptoBuffer* out);
/** Responder: accept a handshake only from expected_initiator_sig_public. */
CRYPTO_API CryptoStatus cipherbird_session2_accept(
    const uint8_t* handshake, size_t hs_len,
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* prekey_secret, size_t psk_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    const uint8_t* responder_sig_secret, size_t rsk_len,
    const uint8_t* expected_initiator_sig_public, size_t ipk_len,
    CryptoSession2* out);
CRYPTO_API CryptoStatus cipherbird_session2_encrypt(
    CryptoSession2 h, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_session2_decrypt(
    CryptoSession2 h, const uint8_t* msg, size_t msg_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API void cipherbird_session2_free(CryptoSession2 h);

/* FIPS profile (assessment r2: C3) Built with -DCIPHERBIRD_PROFILE=fips,
 * every operation below runs inside the OpenSSL FIPS Provider (CMVP
 * certificate #5586, OpenSSL 3.5.9) fetched with "fips=yes"; nothing
 * libsodium-backed is compiled in. In the other profiles
 * cipherbird_fips_available() returns 0 and every call returns
 * CIPHERBIRD_E_UNAVAILABLE. The provider
 * must be initialised once with cipherbird_fips_init before any other call. */

typedef struct {
    int   loaded;              /**< the fips provider is loaded */
    int   self_tests_passed;   /**< its power-up self tests ran and passed */
    int   approved_mode;       /**< default fetches are restricted to fips=yes */
    char* provider_name;       /**< heap strings; free with cipherbird_fips_status_free */
    char* provider_version;
    char* module_directory;
    char* config_file;
} CryptoFipsStatus;

/** 1 when this library was built in the fips profile. */
CRYPTO_API int cipherbird_fips_available(void);
/** Load the validated module from module_dir (fips.so / fips.dylib) using the
 *  OpenSSL config file that includes its fipsmodule.cnf, run the self tests
 *  and enter approved mode. NULL arguments fall back to the environment
 *  variables CIPHERBIRD_FIPS_MODULE_DIR and CIPHERBIRD_FIPS_CONFIG. */
CRYPTO_API CryptoStatus cipherbird_fips_init(const char* module_dir, const char* config_file);
CRYPTO_API CryptoStatus cipherbird_fips_status(CryptoFipsStatus* out);
CRYPTO_API void cipherbird_fips_status_free(CryptoFipsStatus* s);

/** Hash selectors for every hash argument of the fips functions; any other
 *  value is an error. */
#define CIPHERBIRD_FIPS_SHA256   0
#define CIPHERBIRD_FIPS_SHA384   1
#define CIPHERBIRD_FIPS_SHA512   2
#define CIPHERBIRD_FIPS_SHA3_256 3
CRYPTO_API CryptoStatus cipherbird_fips_digest(int hash, const uint8_t* data, size_t len, CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_hmac(int hash,
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_hmac_verify(int hash,
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t len, const uint8_t* tag, size_t tag_len);
CRYPTO_API CryptoStatus cipherbird_fips_hkdf(int hash,
    const uint8_t* ikm, size_t ikm_len, const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len, size_t out_len,
    CryptoBuffer* out);
/** PBKDF2 (SP 800-132): salt at least 16 B, iterations at least 1000, output at least 14 B. */
CRYPTO_API CryptoStatus cipherbird_fips_pbkdf2(int hash,
    const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len,
    unsigned iterations, size_t out_len,
    CryptoBuffer* out);
/** Bytes from the module's CTR_DRBG. */
CRYPTO_API CryptoStatus cipherbird_fips_random(size_t n, CryptoBuffer* out);
/** AES-256-GCM with the IV constructed inside the module: wire = iv(12) | ct | tag(16). */
CRYPTO_API CryptoStatus cipherbird_fips_aes_gcm_encrypt(
    const uint8_t* key, size_t key_len, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_aes_gcm_decrypt(
    const uint8_t* key, size_t key_len, const uint8_t* wire, size_t wire_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out);
/** P-256: public key 65 B uncompressed, private key 32 B; ECDH shared secret
 *  32 B; ECDSA with SHA-256, DER signatures. */
CRYPTO_API CryptoStatus cipherbird_fips_p256_keygen(CryptoKeyPair* out);
CRYPTO_API CryptoStatus cipherbird_fips_p256_ecdh(
    const uint8_t* private_key, size_t sk_len, const uint8_t* peer_public, size_t pk_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_p256_sign(
    const uint8_t* private_key, size_t sk_len, const uint8_t* message, size_t msg_len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_p256_verify(
    const uint8_t* public_key, size_t pk_len, const uint8_t* message, size_t msg_len,
    const uint8_t* signature, size_t sig_len);
/** The public point of a private scalar, computed by libcrypto outside the
 *  module boundary; keep the public key the module exported instead when
 *  the deployment forbids that. */
CRYPTO_API CryptoStatus cipherbird_fips_p256_public_key(const uint8_t* private_key, size_t sk_len, CryptoBuffer* out);

/** Key envelope ("FKR1"): a 32-byte master secret wrapped by up to 16 slots
 *  (PBKDF2-SHA256 passphrases or HKDF-SHA256 key factors), AES-256-GCM.
 *  Opaque handle; free with cipherbird_fips_envelope_free. */
typedef struct cipherbird_fips_envelope_s* CryptoFipsEnvelope;
CRYPTO_API CryptoStatus cipherbird_fips_envelope_create(CryptoFipsEnvelope* out);
CRYPTO_API CryptoStatus cipherbird_fips_envelope_deserialise(
    const uint8_t* blob, size_t blob_len,
    CryptoFipsEnvelope* out);
/** Adding a slot needs an unlocked envelope (freshly created, or unlocked). */
CRYPTO_API CryptoStatus cipherbird_fips_envelope_add_passphrase_slot(
    CryptoFipsEnvelope h, const uint8_t* passphrase, size_t len, unsigned iterations);
CRYPTO_API CryptoStatus cipherbird_fips_envelope_add_key_slot(
    CryptoFipsEnvelope h, const uint8_t* factor, size_t len);
CRYPTO_API CryptoStatus cipherbird_fips_envelope_unlock_with_passphrase(
    CryptoFipsEnvelope h, const uint8_t* passphrase, size_t len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_envelope_unlock_with_key(
    CryptoFipsEnvelope h, const uint8_t* factor, size_t len,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_envelope_remove_slot(CryptoFipsEnvelope h, size_t index);
CRYPTO_API size_t cipherbird_fips_envelope_slot_count(CryptoFipsEnvelope h);
CRYPTO_API CryptoStatus cipherbird_fips_envelope_serialise(CryptoFipsEnvelope h, CryptoBuffer* out);
CRYPTO_API void cipherbird_fips_envelope_free(CryptoFipsEnvelope h);

/** HPKE (RFC 9180) base mode, DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 +
 *  AES-256-GCM, one shot. seal writes the 65-byte enc to *out_enc. */
CRYPTO_API CryptoStatus cipherbird_fips_hpke_p256_seal(
    const uint8_t* pkR, size_t pkR_len, const uint8_t* info, size_t info_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t pt_len, CryptoBuffer* out_enc,
    CryptoBuffer* out);
CRYPTO_API CryptoStatus cipherbird_fips_hpke_p256_open(
    const uint8_t* enc, size_t enc_len, const uint8_t* skR, size_t skR_len,
    const uint8_t* pkR, size_t pkR_len, const uint8_t* info, size_t info_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len,
    CryptoBuffer* out);

/* Version */

/** The engine version MAJOR.MINOR.PATCH, also the version of the C ABI:
 *  a new minor version only adds functions and constants, a new major
 *  version may change or remove them. CMake and the build scripts read these
 *  three numbers, so this is the one place the version is set. */
#define CIPHERBIRD_VERSION_MAJOR 4
#define CIPHERBIRD_VERSION_MINOR 1
#define CIPHERBIRD_VERSION_PATCH 0
#define CIPHERBIRD_STRINGIFY_(x) #x
#define CIPHERBIRD_STRINGIFY(x) CIPHERBIRD_STRINGIFY_(x)
#define CIPHERBIRD_VERSION_STRING CIPHERBIRD_STRINGIFY(CIPHERBIRD_VERSION_MAJOR) "." \
    CIPHERBIRD_STRINGIFY(CIPHERBIRD_VERSION_MINOR) "." CIPHERBIRD_STRINGIFY(CIPHERBIRD_VERSION_PATCH)

/** The ABI version this header describes: the major version in the high
 *  16 bits and the minor version in the low 16 bits. */
#define CIPHERBIRD_ABI_VERSION \
    ((uint32_t)(((uint32_t)CIPHERBIRD_VERSION_MAJOR << 16) | (uint32_t)CIPHERBIRD_VERSION_MINOR))

/** The engine's version string, CIPHERBIRD_VERSION_STRING when it was built.
 *  Static: do not free it. */
CRYPTO_API const char* cipherbird_version(void);

/** The engine's CIPHERBIRD_ABI_VERSION. A binding written against this
 *  header can use the engine when the high 16 bits are equal and the low
 *  16 bits are at least its own. */
CRYPTO_API uint32_t cipherbird_abi_version(void);

/** Families compiled into the engine, reported by cipherbird_features(). A
 *  function of a family the engine lacks still exists and fails with an
 *  error, so a binding can check a bit instead of calling to find out. */
#define CIPHERBIRD_FEATURE_CLASSIC       (1u << 0)  /**< libsodium families: hashes, AEADs, X25519, Ed25519, vault, keyring */
#define CIPHERBIRD_FEATURE_BLAKE3        (1u << 1)  /**< BLAKE3 */
#define CIPHERBIRD_FEATURE_PQ            (1u << 2)  /**< ML-KEM, ML-DSA, SLH-DSA */
#define CIPHERBIRD_FEATURE_OPENSSL       (1u << 3)  /**< AES-256-GCM-SIV, SHA-3, HPKE AES-GCM and the families built on them */
#define CIPHERBIRD_FEATURE_HYBRID        (1u << 4)  /**< the library's own hybrid KEM and signature combiners */
#define CIPHERBIRD_FEATURE_BLS           (1u << 5)  /**< BLS12-381 and BBS */
#define CIPHERBIRD_FEATURE_SECP256K1     (1u << 6)  /**< secp256k1 and the EVM helpers */
#define CIPHERBIRD_FEATURE_P256          (1u << 7)  /**< P-256 ECDSA (ES256) */
#define CIPHERBIRD_FEATURE_STEGO         (1u << 8)  /**< steganography and the media seals */
#define CIPHERBIRD_FEATURE_MEDIA_ENTROPY (1u << 9)  /**< media entropy and the live entropy source */
#define CIPHERBIRD_FEATURE_FIPS          (1u << 10) /**< the OpenSSL FIPS provider functions (cipherbird_fips_*) */
#define CIPHERBIRD_FEATURE_TEST_HOOKS    (1u << 31) /**< a test build with deterministic-nonce entry points; never ship it */

/** The CIPHERBIRD_FEATURE_* bits of the families this engine was built with. */
CRYPTO_API uint32_t cipherbird_features(void);

/* Section: zstd decompression
 *
 * zstd decompression (RFC 8878) with an explicit output bound, by the decoder
 * of the official zstd library (vendored, third_party/zstd). Not cryptography:
 * it is here so that a platform without a zstd decoder (watchOS, Android) can
 * read data that was compressed before it was encrypted, such as cipherpack
 * chunks. Present in every build profile. */

/* Flags of cipherbird_zstd_decompress. */
#define CIPHERBIRD_ZSTD_ONE_FRAME            1u
#define CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE 2u

/** Decompresses src, a sequence of zstd frames, into at most max_output bytes.
 *  Every frame header is checked before anything is decoded or allocated:
 *    CIPHERBIRD_E_ARGUMENT     out is NULL, src is NULL with a non-zero
 *                              src_len, or flags has an unknown bit.
 *    CIPHERBIRD_E_FORMAT       src is empty or not a frame; a frame is
 *                              truncated, corrupt, uses a reserved value or
 *                              fails its checksum or declared size; with
 *                              CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE a frame
 *                              declares no size; bytes follow the last frame;
 *                              or with CIPHERBIRD_ZSTD_ONE_FRAME src is not
 *                              exactly one zstd frame (a second frame, or a
 *                              skippable frame anywhere). The message names
 *                              which.
 *    CIPHERBIRD_E_LIMIT        the output would exceed max_output, by the
 *                              sizes the frames declare (then nothing is
 *                              decoded) or while decoding an unsized frame.
 *    CIPHERBIRD_E_UNAVAILABLE  a frame needs a dictionary; none is supported.
 *    CIPHERBIRD_E_NOMEM        out of memory.
 *  Without CIPHERBIRD_ZSTD_ONE_FRAME, zstd frames and skippable frames may
 *  follow one another (skippable frames are passed over) and the output is
 *  the frames' outputs joined. A cipherpack chunk is read with
 *  CIPHERBIRD_ZSTD_ONE_FRAME and max_output set to the file's chunk_size.
 *  When every frame declares its size, the output buffer is exactly their sum
 *  and the decoder needs no other memory than its context (about 96 KB).
 *  A frame that declares no size is decoded into a buffer of the smaller of
 *  max_output and the most its blocks can hold (blocks times 128 KiB, or the
 *  window when smaller), so a small unsized frame stays cheap under a large
 *  max_output; an unsized frame of many blocks can still need max_output
 *  bytes, so pass a max_output the device can hold, or require the content
 *  size.
 *  On CIPHERBIRD_OK, *out holds the output, malloc'd by the library (data
 *  is never NULL, len may be 0); release it with cipherbird_buffer_free(),
 *  which wipes it. On any other status *out is {NULL, 0}; partial output and
 *  the decoder context are wiped before the call returns. */
CRYPTO_API CryptoStatus cipherbird_zstd_decompress(const uint8_t* src, size_t src_len,
                                          size_t max_output, uint32_t flags,
                                          CryptoBuffer* out);

#ifdef __cplusplus
}
#endif

#endif /* CIPHERBIRD_C_H */
