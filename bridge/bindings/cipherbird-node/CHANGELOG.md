# Changelog

## 2.1.0

- New: true random bytes. `trueRandomBytes(n)` (also `rng.trueBytes(n)`) returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `trueRandomAvailable()` says whether the platform can do it; the web cannot.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Tokens (PASETO v4.local and cb1) draw every nonce fresh from the system, so
  two copies of one server snapshot cannot issue tokens with the same nonce.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


## 2.0.3

- The README states the current platforms, sizes and language coverage.
- No changes in the API or in what the engine does. The Windows engine is a
  new build; the others are the same files as before.

## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

- The binding speaks C ABI 4: every engine call returns a status and the
  message of a failure comes from `cipherbird_last_error()`, read on the
  thread of the call (inside the worker job for `cipherbird.async`). A failed
  call throws `CipherBirdError` with `status`, `statusName` and the engine's
  message; `Status` and `statusName()` are exported. The public API is
  unchanged: checks still answer booleans (false for a failed check, a bad
  argument or malformed input), the token errors keep their messages and
  RangeError, and `ZstdError` keeps `refusal` and `code` and now extends
  `CipherBirdError`. An engine of any other ABI major is refused on load.
- Intel macOS, Linux x64, Linux arm64 and Windows x64 engines are bundled
  under `prebuilds/`, next to the Apple silicon one. They are the pinned, attested desktop
  engines, staged by `scripts/release/stage_desktop.sh` before publishing,
  and the Engines workflow runs this package's suite against each of them.
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
  The WebAssembly engine keeps its speed.

## 1.7.1

- Fixed: the Windows static archive (`libcipherbird_c-windows-x64-mingw.a`)
  carried an `-export:` linker directive for every C ABI function, so a DLL
  that linked it re-exported the whole CipherBird API. Its objects are now
  compiled with `CIPHERBIRD_STATIC` and carry none; CI checks both the
  archive and `cipherbird.dll`, which exports exactly the header's functions.
- The bundled darwin-arm64 prebuild is the attested build of Engines run
  47388271700.

## 1.7.0

- `zstdDecompress(src, maxOutput, { oneFrame, requireContentSize })`, bounded
  zstd decompression by the engine's vendored zstd 1.6.0 decoder, throwing a
  `ZstdError` whose `refusal` names each refusal. Resolved on first use, so the
  package still loads an engine built before it.
- Fixed: AES-256-GCM sealed by the engine's OpenSSL path did not open where
  the compiler moved the output buffer before reading the nonce from it (the
  Windows engine): OpenSSL encrypted under a null IV while the output carried
  the random nonce. The nonce is now copied first. Output elsewhere is
  unchanged byte for byte.
- Fixed: on Apple platforms a host that unloaded the engine with `dlclose`
  and then let a thread exit that had made a libcrypto call crashed in the
  thread's exit cleanup. The thread exit key is now deleted when the image
  unloads.
- The bundled darwin-arm64 prebuild is the attested build of Engines run
  47203445303.

## 1.6.0

- Hardening, with the bundled darwin-arm64 engine from Engines run
  44769079529: `vaultCreate` refuses a key shorter than 32 bytes; keyring
  slots bind their whole memory field; MolecularVault refuses a memory cost
  that is not a multiple of 1024; BBS blind signing verifies the commitment
  proof; DRBG reseed refuses entropy shorter than 32 bytes; stego
  inspection runs the whole reader and BMP, PNG and GIF report their real
  capacity; a JPEG with an oversized Huffman table is refused instead of
  crashing. Data written before this change still opens.
- `XWing.keypairFromSeed` throws a `RangeError` for a seed that is not 32
  bytes and `blsKeygenFromIkm` for IKM shorter than 32 bytes, where they
  returned empty keys before.
- BBS proof generation refuses a disclosed index that is out of range or
  repeated, a signature that does not decode, and a prover blind or nym
  secret that is not 32 bytes. Each of these read past the engine's
  buffers before.
- The engine is renamed CipherBird: its C functions are `cipherbird_*` (were
  `cryptolib_*`) and a library built from source is `libcipherbird_c`. The
  JavaScript API does not change. A library named by
  `CIPHERBIRD_LIBRARY` or `CRYPTOLIB_DYLIB` must come from this release or
  later.
- The binding's directory in the repository is `bridge/bindings/cipherbird-node`.
- Envelopes, tokens, sessions and keys are unchanged byte for byte.

## 1.5.0

- Fixed: calls into libcrypto from many threads could hang on macOS. P-256,
  AES-256-GCM, AES-256-GCM-SIV, HPKE, X-Wing, ML-KEM, ML-DSA, SLH-DSA and
  sntrup761 could stop forever when a signal arrived while a thread waited
  for one of libcrypto's locks, the first calls of a process most of all.
  The engine now does libcrypto's first-use work once, holds signals back
  from a thread while it is inside libcrypto, and runs libcrypto's
  per-thread cleanup with signals blocked when a thread exits. Results are
  unchanged byte for byte.
- The bundled darwin-arm64 engine is the attested build of Engines run
  43595023682. It exports 356 functions (341 in 1.4.0): the eight generic
  token calls and the seven P-256 calls below.
- P-256 ECDSA with SHA-256 (ES256): `p256Available`,
  `p256DeterministicNonces`, `p256GenerateKey`, `p256PublicKey`, `p256Sign`,
  `p256Verify`, `p256PrivateKeyFromPkcs8` and `p256PrivateKeyFromPem`. Raw
  64-byte `r || s` signatures, RFC 6979 nonces, strict PKCS#8 import; the
  bundled desktop engine is built with the curve. See `docs/P256.md`.
- One token API for every format (`docs/TOKEN_API.md`): `Tokens` with
  `formats`, `keygen`, `issue`, `accept`, `peekFormat` and `peekFooter`,
  also as `tokenFormats`, `tokenKeygen`, `tokenIssue`, `tokenAccept`,
  `tokenPeekFormat`, `tokenPeekFooter` and on the `tokens` namespace. A
  format is named by its token header (`v4.local`, `cb1.local`,
  `cb1.public`); the caller always names the one it expects. `TokenStatus`
  gains `format` (-5). The format-named functions of 1.4.0 remain as the same
  calls with the format fixed. The common-schema vectors under
  `tests/vectors/tokens/` run through the generic calls.

## 1.4.0

- PASETO v4.local (`pasetoV4LocalEncrypt`, `pasetoV4LocalDecrypt`, `Paseto`),
  byte for byte the specification and verified against the official vectors.
- cb1, CipherBird's own tokens: `cb1LocalEncrypt`, `cb1LocalDecrypt`,
  `cb1PublicSign`, `cb1PublicVerify` and `Cb1`; BLAKE3 and the Ed25519 +
  ML-DSA-65 hybrid signature on the PASETO v4 shape. Pinned vectors shared
  with every binding.
- `blake2bKeyed` and `blake2bKeyedInto`; the `tokens` namespace; the
  bundled engine carries the ten new entry points (341 shipped).
- Fixed: a JPEG whose scan declared no components, or a zero sampling
  factor, spun the JSteg extractor forever; every MCU loop now stops when
  an iteration consumes no bits. An AVI stream height of INT32_MIN no
  longer negates a signed minimum. Both found by the scheduled fuzz
  campaign; regression tests cover the three inputs.

## 1.3.0

The first npm release, at parity with the cipherbird Dart packages and the
full C ABI of the CryptoLib engine (327 entry points).

- The package is `cipherbird`; the engine is bundled for macOS on Apple
  silicon under `prebuilds/darwin-arm64/libcipherbird.dylib`, self-contained
  (libsodium, liboqs, blst, OpenSSL and BLAKE3 linked statically) and the
  same binary the v1.3.0 GitHub release and the Dart packages ship.
  `CIPHERBIRD_LIBRARY` points at another build; `CRYPTOLIB_DYLIB` still
  works.
- New groups: X-Wing (ML-KEM-768 + X25519), HPKE with a selectable KEM
  (X25519, ML-KEM-768 or X-Wing), Suite v2 signed sealed envelopes,
  Session v2 (the X-Wing ratchet behind an authenticated handshake), the
  live entropy source for streams, the calibrated SP 800-90B health report
  with its summary, the explicit entropy policy, keyring hardware slots,
  the FIPS profile surface (digests, HMAC, HKDF, PBKDF2, AES-256-GCM, P-256,
  HPKE and the key envelope), box and sealed box, ML-DSA, and chunked
  SecretStream helpers.
- The media methods on bytes: steganography, the composed seals and media
  entropy over in-memory carriers through a wiped scratch directory, plus
  `KeyBytesSource` for recipes.
- The domain namespaces of the Dart packages: `hash`, `aead`, `asym`, `bls`,
  `vault`, `keyring`, `entropy`, `stego`, `composed`, `chain`, `suite`,
  `sealed`, `session`, `frost`, `hpke`, `ecvrf`, `bbs`, `oprf`, `opaque`,
  `rng`, `pq`, `channel` and `fips`.
- Easy mode: `SymmetricKey`, `SigningKey`, `VerifyKey`, `KemKeyPair` and
  the `easy` helpers, with the byte layouts and HKDF labels of the Dart
  packages, so a blob made here opens there.
- `async`: any data-in, data-out method runs on one worker thread
  (`cipherbird.async.suite2Seal(...)`), the way the Dart packages move
  heavy work to a background isolate; the Dart `*Async` names are exported
  too.
- TypeScript declarations for the whole surface.
- Fixed: every error slot was declared as `char**`, which koffi decodes
  into a string and loses the pointer; an engine failure through those
  paths threw a type error instead of the engine's message and leaked the
  string. The slots are `void**` now and the message is decoded and freed.
- Errors are prefixed `cipherbird:`; the detect-hidden report field is
  `cipherbirdPayload`.
