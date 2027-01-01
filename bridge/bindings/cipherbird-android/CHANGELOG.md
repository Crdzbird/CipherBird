# Changelog

All notable changes to `io.github.crdzbird:cipherbird-android`. Versions
follow the CipherBird package version; the engine inside has its own version
(4.0.0 for this release) and C ABI version (v4).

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
- No changes in the API or the engine.

## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

The first release on Maven Central. Until 1.7.1 the AAR was built locally
with `scripts/android/build_aar.sh` or taken from a release attachment.

### Added

- Maven Central artifact `io.github.crdzbird:cipherbird-android` with
  sources and javadoc jars and a POM that brings in the Kotlin standard
  library.
- `sha512`, `hmacSha512`, `hmacSha512Verify`, `hkdfDerive` (HKDF-SHA256,
  32 bytes and empty salt and info by default), `x25519Keygen` and
  `x25519SharedSecret`, with device known-answer tests (FIPS 180, RFC 4231,
  RFC 5869, RFC 7748).
- `CipherBird.KeyPair` and `CipherBird.Encaps` implement `Closeable`;
  `close()` or `use {}` wipes the secret key or the shared secret.
- `CipherBirdException.status` and `statusName`, and `CipherBirdStatus` with
  the C ABI v4 codes.
- A README for newcomers, `examples/QuickStart.kt`, and device tests that run
  the quick start and every README snippet.

### Changed (migration from 1.7.1)

- **C ABI v4.** The AAR carries a 4.0.0 engine and its JNI layer speaks the
  v4 convention. Every engine failure is a `CipherBirdException` whose
  `status` is a `CipherBirdStatus` code (`ARGUMENT`, `VERIFY`, `FORMAT`,
  `UNAVAILABLE`, ...); branch on it instead of matching message text. The
  `CipherBirdException(message)` constructor still exists and means status
  `FAILED`.
- `*Verify` methods and `secureEqual` still return `false` for a failed
  check or a malformed argument, but now throw `CipherBirdException` when the
  check could not be made at all (such as `UNAVAILABLE` or `NOMEM`), which
  1.7.1 reported as `false`.
- `ZstdRefusal` is read from the engine status: its constructor value is now
  `status` instead of `code`, and `ZstdException` takes the status and the
  engine's message (`ZstdException(refusal)` still works). A missing content
  size, trailing data and a second frame are all `MALFORMED`, and the message
  names which.
- The AAR now asks for `compileSdk` 26 or later instead of 36.

### Removed

- `ZstdRefusal.NO_CONTENT_SIZE`, `TRAILING_DATA` and `FRAME_COUNT`, which a
  v4 engine never reports (it reports `MALFORMED`), and `ZstdRefusal.code`.
  Replace a `when` branch on one of them with the `MALFORMED` branch.
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
