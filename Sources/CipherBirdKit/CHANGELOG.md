# Changelog

The Swift package: the `CipherBird` product of the `Package.swift` at the
repository root, imported as `CipherBirdKit`. Versions follow the repository
`VERSION`, shared by every CipherBird package.

## 2.1.0

- New: true random bytes. `CipherBird.trueRandomBytes(_:)` returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `CipherBird.trueRandomAvailable` says whether the platform can do it.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


## 2.0.3

- The README states the current platforms, sizes and language coverage.
- No changes in the API or the engine.

## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

First release of the Swift package. Earlier CipherBird releases (up to 1.7.1)
had no Swift Package Manager package; Swift code compiled
`bridge/cipherbird_c.h` itself, as the tools in `bridge/bindings/swift/cli`
still do.

### Added

- `CipherBirdKit`, a Swift layer over the C ABI, as the `CipherBird`
  product. Static functions on `CipherBird` that take any `ContiguousBytes`
  and return `Data`, named as in the Dart and Node packages: SHA-256,
  SHA-512, BLAKE2b, BLAKE3 (plain, keyed, key derivation), HMAC-SHA-256 and
  HMAC-SHA-512 with constant-time verification, HKDF-SHA-256, Argon2id (PHC
  strings and key derivation), XChaCha20-Poly1305, AES-256-GCM, the
  key-committing AEAD, Ed25519, X25519, box and sealed box, ML-KEM, ML-DSA,
  SLH-DSA, the hybrid KEM (X25519 and ML-KEM-768), the X25519 and sntrup761
  hybrid, X-Wing, the hybrid signature (Ed25519 and ML-DSA-65), BLS12-381
  with aggregation, and random bytes.
- `SecretStreamEncryptor` and `SecretStreamDecryptor` for chunked
  encryption of long messages.
- `CipherBirdRecipe` with `SecurityProfile`, the built-in layers, key
  sources and signature schemes, and the protocols to add custom ones. Its
  envelopes are the format every binding shares; the tests open envelopes
  sealed by the Node package.
- `CipherBirdError`, thrown by every call, with the C ABI v4 `status` (a
  `CipherBirdStatus`), its `statusName` and the engine's `message`.
  Verification functions return `Bool` and throw only when the check could
  not be made.
- `SecretBytes`, returned for every secret key, shared secret and derived
  key: its own allocation, zeroed when released, never printed.
- `EngineFeature` and `CipherBird.features`, `version` and `abiVersion`.
  The first call checks that the engine speaks C ABI 4.
- `import CipherBirdKit` re-exports the engine's C module, so the families
  not wrapped yet are callable through the same import.
- A runnable example (`swift run CipherBirdKitExample`), a DocC catalog and
  tests that compile and run every README snippet.

### Requirements

- iOS 15 (device and Apple-silicon simulator) and macOS 12 (arm64), the
  minimums of the framework's slices. Swift tools 5.9 or later.

### Migrating from the C header (engine 3.x, C ABI v3)

The engine is 4.0.0 with C ABI v4, which replaces the per-function error
conventions with one status code; see `docs/ABI_V4.md`.

- With `CipherBirdKit` there is nothing to free and no status to check:
  `let digest = try CipherBird.sha256(data)` replaces the
  `CryptoBufferResult`, `error` and `cipherbird_buffer_result_free` dance,
  and a failure arrives as a thrown `CipherBirdError`.
- Code that keeps calling the C functions (through `import CipherBirdKit`
  or `import CipherBird`) moves to the v4 shape: every fallible function
  returns a `CryptoStatus` and writes its result through an out-parameter;
  read `cipherbird_last_error()` on the same thread for the message, and
  release a `CryptoBuffer` with `cipherbird_buffer_free`. `CryptoResult`,
  `CryptoBufferResult`, `cipherbird_result_free`,
  `cipherbird_buffer_result_free` and every `char** out_error` parameter are
  gone.
- A check (`*_verify`, `secure_equal`, `argon2id_verify_str`) answers
  `CIPHERBIRD_OK` or `CIPHERBIRD_E_VERIFY`; any other status means the check
  could not be made. In `CipherBirdKit` that is `true`, `false`, or a thrown
  error.
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
