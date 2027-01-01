# Changelog

All notable changes to the CipherBird NuGet package. The package version
follows the repository's release line; the engine it bundles is CipherBird
4.0.0, C ABI 4.

## 2.1.0

- New: true random bytes. `CipherBird.TrueRandomBytes(n)` returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `CipherBird.TrueRandomAvailable` says whether the platform can do it; the web cannot.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

The first release on NuGet. Earlier CipherBird releases (up to 1.7.1)
shipped the .NET binding only as source in the repository; the notes below
describe what changed for code written against that source.

### Added

- The engine for `osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64` (glibc
  2.35 or later) and `win-x64` inside the package under
  `runtimes/<rid>/native/`, each the attested build of the Engines workflow.
  `CIPHERBIRD_LIBRARY` still overrides it.
- Hashing and MACs: `Sha512`, `Blake2b` (optionally keyed), `Blake3`,
  `Blake3Keyed`, `Blake3DeriveKey`, `HmacSha256`, `HmacSha256Verify`,
  `HmacSha512`, `HmacSha512Verify`, and `SecureEqual` (constant time).
- Key derivation and passwords: `HkdfExtract`, `HkdfExpand`,
  `Argon2idHashStr`, `Argon2idVerifyStr`, and the
  `Argon2idDefaultOps`/`Argon2idDefaultMemory` constants.
- Key exchange: `X25519Keygen`, `X25519SharedSecret`, `MlKemKeygen`,
  `MlKemEncapsulate`, `MlKemDecapsulate` with the `MlKemLevel` enum.
- Signatures: `MlDsaKeygen`, `MlDsaSign`, `MlDsaVerify` with the
  `MlDsaLevel` enum; P-256 ECDSA (ES256) with `P256Available`,
  `P256DeterministicNonces`, `P256GenerateKey`, `P256PublicKey`, `P256Sign`,
  `P256Verify`, `P256PrivateKeyFromPkcs8` and `P256PrivateKeyFromPem`; BLS12-381
  with `BlsKeygen`, `BlsKeygenFromIkm`, `BlsSign`, `BlsVerify`,
  `BlsAggregate` and `BlsAggregateVerify`.
- `Aes256GcmAvailable`, `CipherBird.AbiMajor`, `SecretBytes.AsSpan()`.
- Errors of C ABI v4: every failure throws `CipherBirdException` with a
  `Status` (`CipherBirdStatus`) and `StatusName`; the boolean checks answer
  `false` for a check that does not hold or malformed input.
- XML documentation for every public member, Source Link, a symbols package
  (`.snupkg`), deterministic release builds, the README, this changelog,
  LICENSE and NOTICE inside the package, and an xUnit test project.

### Changed (breaking, for code written against the repository source)

- Byte parameters are `ReadOnlySpan<byte>` instead of `byte[]`. Calls that
  pass a `byte[]` compile unchanged; `"text"u8` literals, slices and
  `stackalloc` buffers now work without copying. Code that converted a
  method group to a `Func<byte[], ...>` must use a lambda.
- The AEAD, KDF and hash methods take optional arguments: `aad` defaults to
  empty, `HkdfDerive`'s salt and info default to empty and its output length
  to 32, `Argon2idDerive`'s key length to 32 and its costs to the interactive
  defaults.
- Key generators return `KeyPair` (with `PublicKey` and `SecretKey`) instead
  of a `(byte[] pub, byte[] sec)` tuple, and the KEM encapsulations return
  `Encapsulation` (with `Ciphertext` and `SharedSecret`) instead of
  `(byte[] ct, byte[] ss)`. Both deconstruct, so `var (pk, sk) = ...` still
  compiles, and both are `IDisposable` to wipe the secret part.
- `FecEncode` and `FecDecode` take a `FecScheme` instead of an `int`.
- `Init()` refuses an engine of another C ABI major version with
  `CipherBirdStatus.Unavailable`.
- `SecretBytes.Bytes` after a wipe throws `ObjectDisposedException` (a
  subclass of the `InvalidOperationException` it threw before).
- `SecurityProfileExtensions.MlKemLevel()` and `MlDsaLevel()` return the new
  enums instead of `int`. `SlhDsaLevel()`, `SlhDsaHash()`, `SealedTier()` and
  `KdfPreset()` were removed: this package has no SLH-DSA, sealed-messaging
  or keyring API for them to configure.
- `Recipe.Seal`, `Recipe.Open`, `Recipe.WithKey` and `RawKeySource` accept
  `ReadOnlySpan<byte>`. A recipe now wipes each per-layer key after use.
- Argon2id refuses a passphrase containing a NUL character with
  `ArgumentException` instead of silently hashing only the part before it;
  negative lengths throw `ArgumentOutOfRangeException`.

### Migration from the ABI v3 binding

In 1.7.1 the binding was one console project, failures were a
`CipherBirdException` with only a message, and `Init` threw a plain
`Exception`. Reference the `CipherBird` package instead, keep catching
`CipherBirdException`, and branch on its `Status`: `Verify` for a wrong key,
tampered data or a bad signature, `Argument` for a wrong-size key or bad
option, `Format` for malformed input, `Unavailable` for a family the engine
lacks.
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
