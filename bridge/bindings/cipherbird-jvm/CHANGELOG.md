# Changelog

All notable changes to `io.github.crdzbird:cipherbird-jvm`. Versions follow
the CipherBird package version; the engine inside has its own version (4.0.0
for this release) and C ABI version (v4).

## 2.1.0

- New: true random bytes. `trueRandomBytes(n)` returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `trueRandomAvailable()` says whether the platform can do it; the web cannot.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


## 2.0.3

- The README states the current platforms, sizes and language coverage.
- No changes in the API or in what the engine does. The Windows engine is a
  new build; the others are the same files as before.

## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

The first release on Maven Central. Until 1.7.1 the JVM binding was source
in the repository, compiled by hand against an engine you supplied.

### Added

- Maven Central artifact `io.github.crdzbird:cipherbird-jvm` with sources and
  javadoc jars, built with Gradle for Java 22 or later. The jar carries the
  engines for macOS arm64 and x64, Linux x64 and arm64 and Windows x64 under
  `/native/<os>-<arch>/`; `CIPHERBIRD_LIBRARY` or the `cipherbird.path`
  system property still override it.
- Hashing: `sha512`, `blake2b` (plain and keyed), `blake2bKeyed` (native
  output length), `blake3`, `blake3Keyed`, `blake3DeriveKey`, `hmacSha256`,
  `hmacSha256Verify`, `hmacSha512`, `hmacSha512Verify`, `secureEqual`.
- Passwords: `argon2idHashStr` and `argon2idVerifyStr` (PHC strings).
- Key exchange: `x25519Keygen`, `x25519SharedSecret`.
- Signatures: P-256 ES256 (`p256Available`, `p256GenerateKey`,
  `p256PublicKey`, `p256Sign`, `p256Verify`), secp256k1 (`secp256k1Keygen`,
  `secp256k1Pubkey`, `secp256k1Sign`, `secp256k1Verify`, `secp256k1Recover`)
  and BLS12-381 (`blsKeygen`, `blsKeygenFromIkm`, `blsSign`, `blsVerify`).
- Post-quantum: ML-KEM (`mlKemKeygen`, `mlKemEncapsulate`,
  `mlKemDecapsulate`) and ML-DSA (`mlDsaKeygen`, `mlDsaSign`, `mlDsaVerify`)
  at every level, with the `MlKemLevel` and `MlDsaLevel` enums and
  ML-KEM-768 and ML-DSA-65 overloads.
- `aes256gcmAvailable()`, and AEAD overloads without associated data for
  XChaCha20-Poly1305 and AES-256-GCM.
- `abiVersion()`, `features()`, `has(EngineFeature)` and the
  `EngineFeature` enum.
- `CipherBirdException.status()` and `statusName()`, and `CipherBirdStatus`
  with the C ABI v4 codes.
- Complete Javadoc, a README, `examples/QuickStart.java` and
  `examples/QuickStart.kt`, and a JUnit suite with known-answer tests (FIPS
  180, RFC 7693, BLAKE3, RFC 4231, RFC 5869, RFC 8032).

### Changed (migration from 1.7.1)

- **C ABI v4.** The binding speaks the engine's v4 convention: every failure
  is a `CipherBirdException` whose `status()` is a `CipherBirdStatus` code
  (`ARGUMENT`, `VERIFY`, `FORMAT`, `UNAVAILABLE`, ...). Branch on the status
  instead of matching message text. A tampered ciphertext is `VERIFY`, a key
  of the wrong size `ARGUMENT`, bytes that are not an envelope `FORMAT`.
  It needs a v4 engine (4.0.0 or later); the packed one is.
- `*Verify` methods still return `false` for a bad signature or a malformed
  argument, but now throw `CipherBirdException` when the check could not be
  made at all (such as `UNAVAILABLE` or `NOMEM`), which 1.7.1 reported as
  `false`.
- `new CipherBird()` initialises the engine; calling `init()` is no longer
  needed (it is still there and harmless).
- One `CipherBird` may now be shared between threads. In 1.7.1 an instance
  could only be used on the thread that created it.
- The packed engine is extracted once per process instead of once per
  instance.
- `CipherBird.KeyPair` and `CipherBird.Encaps` are `AutoCloseable`; closing
  wipes the secret key or shared secret.
- `randomBytes` takes an `int` count (it took a `long`).
- `fecEncode` and `fecDecode` take a `FecScheme` instead of an `int`.
- `SecurityProfile.mlKemLevel()` and `mlDsaLevel()` return `MlKemLevel` and
  `MlDsaLevel` instead of `int`, so they can be passed to the ML-KEM and
  ML-DSA methods.
- Text arguments that would reach the engine as C strings (passwords,
  paths, BLAKE3 contexts, PHC strings) are refused with
  `IllegalArgumentException` when they contain U+0000, which used to cut
  them short silently.

### Removed

- `SecurityProfile.slhDsaLevel()`, `slhDsaHash()`, `sealedTier()` and
  `kdfPreset()`, which described functions this binding does not wrap.
- `NativeLoader` from the public API; set `CIPHERBIRD_LIBRARY` or
  `-Dcipherbird.path` instead. The old `CRYPTOLIB_DYLIB` variable is no
  longer read.
- The public `RawKeySource`, `PassphraseKeySource` and `KeyFileSource`
  classes; use `Recipe.withKey`, `withPassphrase` and `withKeyFile`.
- `SignatureAlgorithm.fromId` and the implementation classes that leaked
  into the public API from `ProtectionLayer` (`Registry`, `BuiltinLayer`).
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
