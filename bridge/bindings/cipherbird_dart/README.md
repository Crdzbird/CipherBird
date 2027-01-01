# cipherbird_dart

Native cryptography for Dart on the server, in command-line tools, in
desktop programs and in the browser. CipherBird binds its native C++ engine
through `dart:ffi`, or through a WebAssembly build of the same engine on the
web, and ships the compiled library inside the package for the host platform
and for the browser, so a program gets hashing, authenticated encryption, public-key
cryptography, post-quantum algorithms, hybrid key agreement, sealed
messaging, a secure channel, password hashing, vaults, a keyring, anonymous
credentials, threshold signatures, steganography and tokens from one
dependency. It is the plain-Dart twin of the [cipherbird](https://pub.dev/packages/cipherbird)
Flutter plugin: both are generated from one source tree and expose the same
API, with `CipherBird` as the entry point.

| Area | What runs | Notes |
|---|---|---|
| Hashing | SHA-256, SHA-512, BLAKE2b, BLAKE3, Keccak-256 | HMAC, HKDF, incremental BLAKE3 |
| Passwords | Argon2id | PHC strings, derive keys, three cost profiles |
| Symmetric | XChaCha20-Poly1305, AES-256-GCM, key-committing AEAD, SecretStream | the committing mode is the default in easy mode |
| Public key | X25519, Ed25519, boxes, sealed boxes, secp256k1, P-256 ECDSA | EVM addresses and recovery; ES256 where the engine carries the curve |
| Post-quantum | ML-KEM, ML-DSA, SLH-DSA, sntrup761 | FIPS 203, 204 and 205 through liboqs |
| Hybrid | X25519 plus ML-KEM-768, Ed25519 plus ML-DSA-65, X25519 plus sntrup761 | secure if either half holds |
| Protocols | sealed messaging, Noise XX, HPKE, OPAQUE, OPRF, BBS, FROST, ECVRF, BLS, session ratchet | composition of the primitives above |
| Storage | vaults, MolecularVault, keyring with device and passphrase slots | |
| Tokens | PASETO v4.local, cb1.local, cb1.public | v4.local byte for byte the specification; cb1 is CipherBird's own: BLAKE3 and the hybrid signature |
| Media | media entropy with a live stream source, DRBG, Fortuna, steganography, forward error correction | |

## Dart or Flutter?

`cipherbird_dart` is the plain-Dart package: no Flutter dependency, the
engine bundled for the host machine, found through the program's package
configuration. For a Flutter app use
[cipherbird](https://pub.dev/packages/cipherbird) instead; it carries the
engine for Android, iOS, macOS, Linux, Windows and the web and plugs it into
Flutter's build. The two
expose the same classes and methods and run the same test suite.

| | cipherbird_dart | cipherbird |
|---|---|---|
| Depends on | `ffi`, `crypto` and `meta` | Flutter SDK, `ffi` and `meta` |
| Engine binaries | bundled for macOS on Apple silicon and, as WebAssembly, the web; `install_engine` downloads it for Linux, Windows and Intel macOS | bundled for Android arm64-v8a and x86_64, iOS device and simulator, macOS and the web; downloaded and checked by the app's build for Linux and Windows |
| How the engine is found | the package's `native/` directory via `.dart_tool/package_config.json`, the current directory or the script location; the package asset on the web | the process image on iOS and macOS, `jniLibs` on Android, the app's own folder on Linux and Windows, the package asset on the web |
| Download size | about 3 MB | about 20 MB |
| API, wire formats, tests | identical | identical |

## Install

```bash
dart pub add cipherbird_dart
```

| Platform | Status |
|---|---|
| macOS, Apple silicon | library bundled under `native/darwin-arm64` |
| Web (dart2js and dart2wasm) | WebAssembly engine bundled under `lib/assets` |
| Linux x64 and arm64, Windows x64, Intel macOS | one command downloads it: `dart run cipherbird_dart:install_engine` |

`install_engine` downloads this machine's engine from the CipherBird release
of the package version, refuses it unless its SHA-256 equals the one pinned
in the package's `desktop_engines.sha256`, and writes it to
`native/<os>-<arch>/` under the current directory (or the directory given as
its argument), where the loader finds it. Each engine is the attested build
of the repository's Engines workflow. Run it in the project directory, and
ship the `native/` folder next to a compiled program.

No setup call is needed. `CipherBird.load()` resolves the library in this
order: an explicit path, the `CIPHERBIRD_LIBRARY` environment variable, the
bundled copy found through the program's `.dart_tool/package_config.json`,
the current directory or the directory above the running script, then the
loader path. A release build (`dart compile exe`, or any build with
`dart.vm.product`) skips the environment variable, the package
configuration and the current directory: it opens only an explicit path or
`native/<os>-<arch>/` beside the executable's directory, so ship the library
file with the binary or pass its path.

`CipherBird.preload()` returns immediately on native platforms; the first
use of `CipherBird.instance` opens the library synchronously. In the browser
it is the one await that fetches and compiles the engine, unless the page
boots the engine itself and the build opts in to adopting it, see Web.

## Hardware slots

The keyring's hardware slots (`keyringBeginHardwareSlot`,
`keyringSetHardwareBlob`, `keyringSlotType`, `keyringHardwareSlot`,
`keyringUnlockWithHardwareFactor`) are available here for programs that
bring their own key module; the Secure Enclave and Android Keystore
integration (`HardwareKey`) ships only in the Flutter plugin.

## Web

The package also runs in the browser, compiled with either `dart compile js`
or `dart compile wasm`. The engine ships inside the package as
`lib/assets/cipherbird.js` and `lib/assets/cipherbird.wasm` (about 3 MB),
served by `webdev` and `dart test -p chrome` under
`packages/cipherbird_dart/assets/`. Browsers compile a module of that size
asynchronously, so await `CipherBird.preload()` once before the first use
(`CipherBird.ready` is the same future for code that runs later):

```dart
Future<void> main() async {
  await CipherBird.preload();
  final digest = CipherBird.instance.sha256('abc'.bytes).hex;
}
```

`dart run cipherbird_dart:web_setup` inserts the engine tag into
`web/index.html` with the Subresource Integrity digest of the bundled file,
so the download starts early and the browser refuses changed bytes; rerun
it after upgrading the package. To add it by hand, take the digest from
`lib/src/engine_integrity.dart`. The loader and the worker check the same
digests on everything they fetch.

To drop the await, run `web_setup --boot` (adds `cipherbird_boot.js`, which
instantiates the engine as soon as it arrives) and compile with
`-DCIPHERBIRD_PAGE_ENGINE=true`; the package then adopts the page's engine
synchronously. This is off by default because it trusts the
`self.cipherbirdEngine` global, that is, every script on the page. Keep the
await where the first use may run before the boot script finishes; it
returns at once when the engine is already there.

The browser build is not approved for long-lived keys or card data, and
`CipherBird.requireApprovedFor` fails closed for them on the web: the
engine's linear memory is readable by every script on the page, so keys
that outlive one operation belong on the native platforms, where the
package wipes its native copies on free and `SecretBytes` gives key
material a definite end of life.

For a deployment that does not serve `packages/`, copy the two files next to
the app and pass their location: `CipherBird.preload(library:
'/engine/cipherbird.js')`. In the browser there are no isolates, so
`CipherBirdIsolateRunner` runs every job, the Argon2id ones and any
`EngineCallJob` behind the asynchronous methods, in a web worker
(`cipherbird_worker.js`, spawned when the engine loads) that holds its own
engine; the file-path methods have byte-based twins that work in the
browser through the engine's in-memory file system, and AES-256-GCM uses
OpenSSL's portable implementation with byte-identical output. Everything else,
including every envelope and key format, matches the native build.

`dart run cipherbird_dart:web_setup --check` reads the page and reports what it has
and lacks: the two tags and whether their digests are current, a preload
link, and a Content Security Policy that lets the worker spawn, plus the
host settings it cannot see.

### Keeping the engine in the worker

`CipherBird.preload(workerOnly: true)` loads no engine on the page: the
worker holds the only one, every asynchronous method runs there, and the
synchronous methods throw with a message that says so. Key material then
never sits in the page's linear memory, which a script injected into the
page could read; such a script can still message the worker, so this is
defence in depth, not isolation. In this mode, with keyring slots wrapped
by the browser key module, `approvedFor(ProtectedDataClass.longLivedKeys)`
is true in the browser; card data stays refused there.

### Serving the engine

The engine is fetched with its subresource integrity digest and
instantiated from the verified bytes, so the host can serve it as any
static file. Three settings make it fast:

- Compress with Brotli (or gzip): the 2.99 MB engine is about 0.9 MB on
  the wire under Brotli.
- Send `Cache-Control: public, max-age=31536000, immutable` for
  `cipherbird.wasm` and `cipherbird.js`; a new package version ships new
  digests, so a cached engine is never used with the wrong digest.
- Add `<link rel="preload" href=".../cipherbird.wasm" as="fetch" crossorigin>`
  next to the two boot tags so the download starts with the page.

A Content Security Policy without `unsafe-eval` is enough: the engine is
instantiated from bytes, not evaluated. The cross-origin isolation
headers (`Cross-Origin-Opener-Policy: same-origin` and
`Cross-Origin-Embedder-Policy: require-corp`) are not needed by this
engine; they will select a threaded engine when one ships.

## Quick start

```dart
import 'package:cipherbird_dart/cipherbird_dart.dart';

void main() {
  final key = SymmetricKey.generate();
  final box = key.encryptText('meet at dawn');
  print(key.decryptText(box));

  final signer = SigningKey.generate(algorithm: SignatureAlgorithm.hybrid);
  final signature = signer.signText('release 1.0.0');
  print(signer.verifyKey.verifyText('release 1.0.0', signature));

  final me = KemKeyPair.generate();
  final blob = KemKeyPair.encryptTextFor(me.publicKey, 'for your eyes only');
  print(me.decryptText(blob));
}
```

The easy-mode classes make the safe choice: the key-committing AEAD,
Argon2id for passphrases, HKDF for sub-keys and the post-quantum hybrid
signature.

```dart
final salt = CipherBird.instance.easy.randomBytes(16);
final key = SymmetricKey.fromPassphrase('correct horse battery staple', salt: salt);
final databaseKey = key.derive('database');
```

## Recipes

Each snippet below runs as written in `test/readme_test.dart`, with
`final lib = CipherBird.instance;`. Bytes are `Uint8List`; `'text'.bytes`
and `bytes.text` convert.

Hash:

```dart
final digest = lib.hash.sha256('hello'.bytes);
final long = lib.hash.blake3('hello'.bytes, outLen: 64);
```

Encrypt and decrypt with an AEAD. The associated data (`'v1'` here) is
authenticated but not encrypted, and must match when opening:

```dart
final key = lib.aead.symKeygen();
final sealed = lib.aead.xchacha20Encrypt('secret'.bytes, key, 'v1'.bytes);
final opened = lib.aead.xchacha20Decrypt(sealed, key, 'v1'.bytes);
key.wipe();
```

Sign and verify:

```dart
final pair = lib.asym.ed25519Keygen();
final sig = lib.asym.ed25519Sign('message'.bytes, pair.secretKey);
final ok = lib.asym.ed25519Verify('message'.bytes, sig, pair.publicKey);
```

Passwords. `hashPassword` returns an Argon2id PHC string that records its
own salt and cost, so store it as it is and check it with `verifyPassword`.
The cost has two knobs: `ops`, the number of passes over memory (CPU time),
and `mem`, the memory each hash fills, in bytes. Memory is what makes a
guessing attack expensive, so raise it as far as the slowest device you
support can bear. `SecurityProfile.balanced` (the default) is 2 passes over
64 MiB, `high` 3 over 256 MiB and `maximum` 4 over 512 MiB.
`argon2idDerive` stretches a passphrase into a key with the cost you pick:

```dart
final phc = lib.easy.hashPassword('correct horse battery staple');
final valid = lib.easy.verifyPassword('correct horse battery staple', phc);
final salt = lib.easy.randomBytes(16);
final key = lib.hash.argon2idDerive(
  'correct horse battery staple',
  salt,
  ops: 3,
  mem: 128 * 1024 * 1024,
);
```

Key encapsulation, post-quantum (ML-KEM-768) and hybrid (X25519 plus
ML-KEM-768, secure while either half holds). Both sides end with the same
32-byte secret:

```dart
const level = MlKemLevel.level768;
final bob = lib.pq.mlKem.keygen(level);
final (ciphertext, secret) = lib.pq.mlKem.encapsulate(bob.publicKey, level);
final same = lib.pq.mlKem.decapsulate(ciphertext, bob.secretKey, level);

final hybrid = lib.pq.hybridKem.keygen();
final (ct, shared) = lib.pq.hybridKem.encapsulate(hybrid.publicKey);
final sharedToo = lib.pq.hybridKem.decapsulate(ct, hybrid.secretKey);
```

`lib.pq.mlDsa`, `lib.pq.slhDsa` and `lib.pq.hybridSig` sign the same way
as Ed25519; `lib.sealed` and the recipes below put the pieces together.

## Secrets and resources

Keys come back as plain `Uint8List`s that you own: call `wipe()` on one
(it fills it with zeros) when you are done with it, and `destroy()` on a
`SymmetricKey` or `KemKeyPair`. Native copies the engine makes of a key are
wiped and freed before each call returns. Objects that hold engine state
(`Session`, `Session2`, `HpkeContext`, the sealed stream sealers and
openers, `SecretStreamEncryptor` and `SecretStreamDecryptor`, `Drbg`,
`Fortuna`, live entropy sources, `FipsEnvelope`) must be closed with
`close()`, which wipes that state; do not use an object after closing it.

The API reference documents every public type and member:
https://pub.dev/documentation/cipherbird_dart/latest/

## Easy mode

| Class | Create | Use | Underneath |
|---|---|---|---|
| `SymmetricKey` | `generate()`, `fromBytes`, `fromHex`, `fromBase64`, `fromPassphrase(salt:)` | `encrypt`, `decrypt`, `encryptText`, `decryptText`, `derive(purpose)`, `asKeySource`, `destroy()` | key-committing AEAD, HKDF-SHA256, Argon2id |
| `SigningKey` | `generate(algorithm:)`, `fromBytes` | `sign`, `signText`, `verifyKey`, `scheme` | Ed25519, or Ed25519 plus ML-DSA-65 |
| `VerifyKey` | `fromBytes`, `fromHex` | `verify`, `verifyText`, `scheme` | |
| `KemKeyPair` | `generate()`, `fromBytes` | `encapsulate`, `decapsulate`, `encryptFor`, `decrypt`, `encryptTextFor`, `decryptText` | X25519 plus ML-KEM-768, HKDF, committing AEAD |
| `Identity` | `lib.easy.identity(tier)` | `sealText`, `openText`, `seal`, `open`, streaming sealers and openers | Flagship or Fortress sealed messaging |

| Utility on `lib.easy` | Returns |
|---|---|
| `hashPassword(password)`, `verifyPassword(password, phc)` | an Argon2id PHC string to store, and whether a password matches |
| `randomBytes(n)`, `randomHex(n)`, `token()` | OS randomness, as bytes, hex or a URL-safe token |
| `sha256Hex(text)` | the digest as hex |
| `symmetricKeyFromPassphraseAsync`, `hashPasswordAsync`, `verifyPasswordAsync` | the Argon2id operations on a worker isolate through `CipherBirdRunner` |

| Expression | Result |
|---|---|
| `'text'.bytes`, `'ab12'.hexBytes`, `'aGk='.base64Bytes` | bytes |
| `bytes.hex`, `bytes.base64`, `bytes.base64Url`, `bytes.text` | strings |
| `bytes.constantTimeEquals(other)`, `bytes.concat(other)`, `bytes.wipe()`, `list.u8` | compare without leaking, join, zero, convert |

## Full API

All 357 native operations are reachable on `CipherBird`, flat or through
grouped views. Every operation takes and returns `Uint8List`, throws on
failure and never returns partial data.

| Group | Operations |
|---|---|
| `lib.hash` | SHA-256, SHA-512, BLAKE2b, BLAKE3, HMAC, HKDF, Argon2id |
| `lib.aead` | XChaCha20-Poly1305, AES-256-GCM, committing AEAD, SecretStream |
| `lib.asym` | Ed25519, X25519, boxes, sealed boxes |
| `lib.pq` | `mlKem`, `mlDsa`, `slhDsa`, `hybridKem`, `hybridSig`, `sntrup`, X-Wing |
| `lib.sealed`, `lib.channel`, `lib.session` | sealed messaging, Noise XX, forward-secret ratchet |
| `lib.hpke`, `lib.opaque`, `lib.oprf` | HPKE, OPAQUE login, OPRF |
| `lib.bbs`, `lib.frost`, `lib.ecvrf`, `lib.bls` | anonymous credentials, threshold Ed25519, VRF, BLS12-381 |
| `lib.vault`, `lib.keyring`, `lib.suite`, `lib.composed` | vaults, keyrings, one-call combinations |
| `lib.entropy`, `lib.stego`, `lib.rng`, `lib.chain` | media entropy, steganography, DRBG and Fortuna, Keccak and secp256k1 |
| `lib.tokens` | any token format by name: PASETO v4.local, cb1.local and cb1.public today; keyed BLAKE2b at a chosen length |
| `p256*` | P-256 ECDSA with SHA-256 (ES256): keys, raw 64-byte signatures, strict PKCS#8 import; flat methods |

### Errors

An engine failure throws `CipherBirdException` (an `Exception`) with the
engine's C ABI v4 status: `status` is the code, `statusName` its name such as
`CIPHERBIRD_E_VERIFY`, and `message` the engine's text. The codes are
constants on `CipherBirdStatus` (`argument`, `verify`, `format`,
`unavailable`, ...); branch on `status`, not on the message. Checks keep
returning a bool: a signature, MAC or proof that does not hold is `false`.
`TokenException`, `ZstdException` and `SecretStreamException` stay as they
were and carry the engine failure in `cause`.

```dart
try {
  lib.xchacha20Decrypt(ciphertext, key);
} on CipherBirdException catch (e) {
  if (e.status == CipherBirdStatus.verify) {
    print('tampered: ${e.message}');
  }
}
```

## Post-quantum envelopes

The standards-track surface a regulated deployment uses, all over X-Wing
(ML-KEM-768 + X25519) with the Ed25519 + ML-DSA-65 hybrid signature:

```dart
final bob = lib.xwingKeygen();
final alice = lib.hybridSigKeygen();
final env = lib.suite2Seal(message, bob.publicKey, alice.secretKey, aad: ctx);
final plain = lib.suite2Open(env, bob.secretKey, bob.publicKey, alice.publicKey, aad: ctx);
```

The Suite v2 signature covers the recipient key, the KEM ciphertext and the
associated data, so an envelope cannot be re-addressed. Session v2 is the
forward-secret ratchet behind an authenticated handshake: the responder
publishes a prekey bundle signed by its identity (`generateSession2Prekey`),
the initiator verifies it and signs the handshake (`initiateSession2`), and
the responder accepts only the identity it expects (`acceptSession2`), which
the application pins through a directory, a certificate or a prior session.
HPKE takes a KEM of your choice through `HpkeKem` and the `*Kem` setup
calls, and every `SecurityProfile` selects X-Wing.

`ProtectedDataClass` with `approvedFor` and `requireApprovedFor` state what a
build is approved to protect: native builds everything, the web build
ephemeral data only.

## Profiles and recipes

| Profile | KEM | Signature | Sealed tier | AEAD cascade | Argon2id |
|---|---|---|---|---|---|
| `balanced` | ML-KEM-768 | ML-DSA-65 | Flagship | XChaCha20-Poly1305 | 2 passes, 64 MiB |
| `high` | ML-KEM-768 | ML-DSA-65 | Flagship | XChaCha20-Poly1305, AES-256-GCM | 3 passes, 256 MiB |
| `maximum` | ML-KEM-1024 | ML-DSA-87 | Fortress | XChaCha20-Poly1305, AES-256-GCM, key-committing | 4 passes, 512 MiB |

```dart
final recipe = lib
    .maximumSecurity()
    .withPassphrase('correct horse battery staple')
    .signedBy(identity.secretKey, algorithm: SignatureAlgorithm.hybrid)
    .verifiedBy(identity.publicKey);
final envelope = recipe.seal(secret);
final back = recipe.open(envelope);
```

Each layer gets its own HKDF-derived key, the header is authenticated by
every layer, the order sign, encrypt, correct, conceal is fixed, and any
failure throws before data is returned. `ProtectionLayer`, `CascadeLayer`,
`KeySource` and `SignatureScheme` can be subclassed to add your own parts;
ids 0 to 127 are reserved and the wire name feeds the key derivation, so a
mismatched implementation fails the authentication tag.

## How it compares

| | cipherbird_dart | pointycastle 4.0 | cryptography 2.9 | crypto 3.0 |
|---|---|---|---|---|
| Implementation | C++ engine over `dart:ffi` | pure Dart | pure Dart | pure Dart |
| Hashing | SHA-2, BLAKE2b, BLAKE3, Keccak, HMAC, HKDF | SHA-2, SHA-3, BLAKE2b, HMAC, HKDF | SHA-2, BLAKE2, HMAC, HKDF | SHA-2, HMAC |
| AEAD | XChaCha20-Poly1305, AES-256-GCM, key-committing, streaming | ChaCha20-Poly1305, AES-GCM | ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM | none |
| Password hashing | Argon2id | Argon2 | Argon2id | none |
| Post-quantum | ML-KEM, ML-DSA, SLH-DSA, sntrup761, hybrids | none | none | none |
| Signatures | Ed25519, hybrid, BLS, secp256k1, P-256 | ECDSA, RSA | Ed25519; ECDSA in browsers only | none |
| Protocols | sealed messaging, Noise XX, HPKE, OPAQUE, OPRF, BBS, FROST, VRF, ratchet | none | none | none |
| Safe-default layer | easy mode, profiles, recipes | no | partial | no |
| Same wire format in other languages | nine other languages, verified | no | no | no |
| Web | yes, the same engine as WebAssembly | yes | yes | yes |

### Measured

The harness in `cipherbird_dart/benchmark/bench.dart` repeats each operation
in batches for a fixed time after a warm-up and reports the median batch.
Apple M3 Max, macOS 27.2.1, Dart 3.14.2, pointycastle 4.0.0, cryptography
2.9.0, crypto 3.0.8, measured on 2026-12-15 with the 2.0.0 engine.
Throughput rows are in MB/s on 1 MiB inputs; the rest are operations per
second. Every cell also gives the time of one operation, and every
comparison cell the factor and the time difference against cipherbird for
that one operation (a positive difference is time the other package needs on
top). Another process used about three of the 14 cores during the session,
for every package alike. `docs/BENCHMARKS.md` in the repository compares
more libraries, sizes and whole workflows.

| Operation | cipherbird (native) | pointycastle | cryptography | crypto |
|---|---|---|---|---|
| SHA-256, 1 MiB | 2363 MB/s, 423.2 us | 111 MB/s, 9.01 ms (21.3x slower, +8.59 ms) | 131 MB/s, 7.66 ms (18.1x slower, +7.23 ms) | 139 MB/s, 7.18 ms (17.0x slower, +6.76 ms) |
| BLAKE2b-512, 1 MiB | 1164 MB/s, 859.0 us | 42 MB/s, 24.0 ms (27.9x slower, +23.1 ms) | n/a | n/a |
| BLAKE3, 1 MiB | 1823 MB/s, 548.5 us | n/a | n/a | n/a |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 482 MB/s, 2.08 ms | 72 MB/s, 13.9 ms (6.7x slower, +11.8 ms) | 35 MB/s, 28.7 ms (13.8x slower, +26.6 ms) | n/a |
| AES-256-GCM encrypt, 1 MiB | 1955 MB/s, 511.5 us | 1 MB/s, 676.7 ms (1323.0x slower, +676.2 ms) | 17 MB/s, 57.5 ms (112.5x slower, +57.0 ms) | n/a |
| Ed25519 sign, 1 KiB | 68811 ops/s, 14.5 us | n/a | 566 ops/s, 1.77 ms (121.6x slower, +1.75 ms) | n/a |
| Ed25519 verify, 1 KiB | 30524 ops/s, 32.8 us | n/a | 561 ops/s, 1.78 ms (54.4x slower, +1.75 ms) | n/a |
| X25519 shared secret | 37331 ops/s, 26.8 us | n/a | 2017 ops/s, 495.8 us (18.5x slower, +469.0 us) | n/a |
| Argon2id, 64 MiB, 2 passes | 19.7 ops/s, 50.7 ms | 2.4 ops/s, 412.9 ms (8.1x slower, +362.2 ms) | 3.4 ops/s, 295.4 ms (5.8x slower, +244.7 ms) | n/a |
| ML-KEM-768 keygen + encapsulate + decapsulate | 27296 ops/s, 36.6 us | n/a | n/a | n/a |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 7907 ops/s, 126.5 us | n/a | n/a | n/a |
| ML-DSA-65 sign, 1 KiB | 11004 ops/s, 90.9 us | n/a | n/a | n/a |
| ML-DSA-65 verify, 1 KiB | 25839 ops/s, 38.7 us | n/a | n/a | n/a |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 5596 ops/s, 178.7 us | n/a | n/a | n/a |
| X-Wing keygen + encapsulate + decapsulate | 7021 ops/s, 142.4 us | n/a | n/a | n/a |
| HPKE X-Wing seal + open, 1 KiB | 7735 ops/s, 129.3 us | n/a | n/a | n/a |
| Suite v2 seal + open, 1 KiB | 2972 ops/s, 336.5 us | n/a | n/a | n/a |
| Session v2 handshake (prekey, initiate, accept) | 1450 ops/s, 689.5 us | n/a | n/a | n/a |
| Session v2 message encrypt + decrypt, 1 KiB | 43432 ops/s, 23.0 us | n/a | n/a | n/a |

The same measurements as time only, against the fastest alternative for
each operation:

| Operation | cipherbird (native) | fastest alternative | time per operation | difference |
|---|---|---|---|---|
| SHA-256, 1 MiB | 423.2 us | crypto | 7.18 ms | +6.76 ms |
| BLAKE2b-512, 1 MiB | 859.0 us | pointycastle | 24.0 ms | +23.1 ms |
| BLAKE3, 1 MiB | 548.5 us | none | | |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 2.08 ms | pointycastle | 13.9 ms | +11.8 ms |
| AES-256-GCM encrypt, 1 MiB | 511.5 us | cryptography | 57.5 ms | +57.0 ms |
| Ed25519 sign, 1 KiB | 14.5 us | cryptography | 1.77 ms | +1.75 ms |
| Ed25519 verify, 1 KiB | 32.8 us | cryptography | 1.78 ms | +1.75 ms |
| X25519 shared secret | 26.8 us | cryptography | 495.8 us | +469.0 us |
| Argon2id, 64 MiB, 2 passes | 50.7 ms | cryptography | 295.4 ms | +244.7 ms |
| ML-KEM-768 keygen + encapsulate + decapsulate | 36.6 us | none | | |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 126.5 us | none | | |
| ML-DSA-65 sign, 1 KiB | 90.9 us | none | | |
| ML-DSA-65 verify, 1 KiB | 38.7 us | none | | |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 178.7 us | none | | |
| X-Wing keygen + encapsulate + decapsulate | 142.4 us | none | | |
| HPKE X-Wing seal + open, 1 KiB | 129.3 us | none | | |
| Suite v2 seal + open, 1 KiB | 336.5 us | none | | |
| Session v2 handshake (prekey, initiate, accept) | 689.5 us | none | | |
| Session v2 message encrypt + decrypt, 1 KiB | 23.0 us | none | | |

The same suite in Chrome 159, compiled with dart2js, against the
WebAssembly engine (`dart test -p chrome` in `benchmark/`). Two columns
need reading with care. `cryptography` hands SHA-256, AES-GCM and the
Ed25519 and X25519 operations to the browser's own Web Crypto API, which is
native code with hardware AES and SHA; on SHA-256, AES-GCM and Ed25519
verification it is faster than the engine. `pointycastle` and `crypto` stay
pure Dart, and `pointycastle`'s ChaCha20 implementation does not run under
dart2js. On what Web Crypto does not offer, the engine remains the fast
option in the browser: BLAKE2b, BLAKE3, XChaCha20-Poly1305, Argon2id and the
post-quantum algorithms. The WebAssembly engine runs AES-256-GCM in constant
time without hardware help, which makes it the slow cipher in a browser:
prefer XChaCha20-Poly1305 there when the format is yours to choose.

| Operation | cipherbird (WebAssembly) | pointycastle | cryptography | crypto |
|---|---|---|---|---|
| SHA-256, 1 MiB | 142 MB/s, 7.06 ms | 6 MB/s, 170.4 ms (24.1x slower, +163.3 ms) | 2020 MB/s, 495.1 us (14.3x faster, -6.56 ms) | 164 MB/s, 6.11 ms (1.2x faster, -951.0 us) |
| BLAKE2b-512, 1 MiB | 191 MB/s, 5.22 ms | 4 MB/s, 283.7 ms (54.3x slower, +278.5 ms) | n/a | n/a |
| BLAKE3, 1 MiB | 180 MB/s, 5.55 ms | n/a | n/a | n/a |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 147 MB/s, 6.82 ms | error: PlatformException | 50 MB/s, 20.1 ms (2.9x slower, +13.2 ms) | n/a |
| AES-256-GCM encrypt, 1 MiB | 14 MB/s, 69.3 ms | 1 MB/s, 1.11 s (16.0x slower, +1.04 s) | 2131 MB/s, 469.2 us (147.7x faster, -68.8 ms) | n/a |
| Ed25519 sign, 1 KiB | 28032 ops/s, 35.7 us | n/a | 20010 ops/s, 50.0 us (1.4x slower, +14.3 us) | n/a |
| Ed25519 verify, 1 KiB | 12254 ops/s, 81.6 us | n/a | 24765 ops/s, 40.4 us (2.0x faster, -41.2 us) | n/a |
| X25519 shared secret | 15724 ops/s, 63.6 us | n/a | 15331 ops/s, 65.2 us (1.0x slower, +1.63 us) | n/a |
| Argon2id, 64 MiB, 2 passes | 22.9 ops/s, 43.7 ms | 0.1 ops/s, 12.54 s (286.9x slower, +12.50 s) | 0.4 ops/s, 2.75 s (63.0x slower, +2.71 s) | n/a |
| ML-KEM-768 keygen + encapsulate + decapsulate | 9452 ops/s, 105.8 us | n/a | n/a | n/a |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 3365 ops/s, 297.2 us | n/a | n/a | n/a |
| ML-DSA-65 sign, 1 KiB | 3199 ops/s, 312.6 us | n/a | n/a | n/a |
| ML-DSA-65 verify, 1 KiB | 9291 ops/s, 107.6 us | n/a | n/a | n/a |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 1923 ops/s, 520.1 us | n/a | n/a | n/a |
| X-Wing keygen + encapsulate + decapsulate | 3191 ops/s, 313.4 us | n/a | n/a | n/a |
| HPKE X-Wing seal + open, 1 KiB | 2292 ops/s, 436.4 us | n/a | n/a | n/a |
| Suite v2 seal + open, 1 KiB | 1188 ops/s, 842.1 us | n/a | n/a | n/a |
| Session v2 handshake (prekey, initiate, accept) | 575 ops/s, 1.74 ms | n/a | n/a | n/a |
| Session v2 message encrypt + decrypt, 1 KiB | 12953 ops/s, 77.2 us | n/a | n/a | n/a |

As time only, against the fastest alternative in the browser:

| Operation | cipherbird (WebAssembly) | fastest alternative | time per operation | difference |
|---|---|---|---|---|
| SHA-256, 1 MiB | 7.06 ms | cryptography | 495.1 us | -6.56 ms |
| BLAKE2b-512, 1 MiB | 5.22 ms | pointycastle | 283.7 ms | +278.5 ms |
| BLAKE3, 1 MiB | 5.55 ms | none | | |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 6.82 ms | cryptography | 20.1 ms | +13.2 ms |
| AES-256-GCM encrypt, 1 MiB | 69.3 ms | cryptography | 469.2 us | -68.8 ms |
| Ed25519 sign, 1 KiB | 35.7 us | cryptography | 50.0 us | +14.3 us |
| Ed25519 verify, 1 KiB | 81.6 us | cryptography | 40.4 us | -41.2 us |
| X25519 shared secret | 63.6 us | cryptography | 65.2 us | +1.63 us |
| Argon2id, 64 MiB, 2 passes | 43.7 ms | cryptography | 2.75 s | +2.71 s |
| ML-KEM-768 keygen + encapsulate + decapsulate | 105.8 us | none | | |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 297.2 us | none | | |
| ML-DSA-65 sign, 1 KiB | 312.6 us | none | | |
| ML-DSA-65 verify, 1 KiB | 107.6 us | none | | |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 520.1 us | none | | |
| X-Wing keygen + encapsulate + decapsulate | 313.4 us | none | | |
| HPKE X-Wing seal + open, 1 KiB | 436.4 us | none | | |
| Suite v2 seal + open, 1 KiB | 842.1 us | none | | |
| Session v2 handshake (prekey, initiate, accept) | 1.74 ms | none | | |
| Session v2 message encrypt + decrypt, 1 KiB | 77.2 us | none | | |

Every cipherbird call copies its input into native memory and the result
back, so the throughput rows include that cost. pointycastle's AES-GCM is a
pure-Dart table implementation with no hardware acceleration. There is no
pure-Dart ML-KEM in these packages. Run the harness yourself:

```bash
cd benchmark && dart pub get && dart run bench.dart
```

## Verifying

`dart test` runs the Flutter plugin's tests against the bundled library
(199 in 2.0.0; the tests of the plugin's hardware keys and validated modules
stay with the plugin), including every snippet of this README
(`test/readme_test.dart`) and the structure rules the code follows (one
declaration per file, 100 lines, no `else`, no inline comments). The
verification harnesses the repository's Makefile drives, the cross-language
recipe interop among them, live in the repository and are not part of the
published package.

## Engine

The engine is a C++20 core with a
pure C ABI of 391 functions, bindings for ten languages, known-answer tests
from the official sources, and a cross-language conformance harness. Its
repository holds the build, the tests, the benchmark and the design notes.
Everything is MIT licensed; the vendored dependencies are BSD, MIT, Apache
or public domain. The license requires that the copyright notice, which
credits the author Crdzbird, is kept in every copy or substantial portion of
this software.

## Media entropy: the health report and a live source

`assessFileHealth(path)` returns every number behind the verdict: the two
SP 800-90B estimates (`mcvBitsPerByte`, `markovBitsPerByte`) and their
minimum, the sample size, the longest run of one byte with the
`rctCutoff` it is judged against, the peak window count with `aptCutoff`,
both verdicts, and `summary`, the engine's own explanation one line per
signal. The cutoffs are calibrated against `floorBitsPerByte` (1.0 by
default, the same floor the harvests require), so a real photo with a
short run of padding passes and a blank image fails; a refusal from
`entropyFromFile` or `entropyFromFileWithPolicy` names the figure, the
cutoff and the setting that would relax it.

`trueRandomBytes(n)` (also `lib.rng.trueBytes(n)`) returns bytes made from
physical noise measured during the call: the processor's timing, checked with
health tests, extracted with a Toeplitz matrix and mixed with the system
generator, so the result is never weaker than `randomBytes`. It takes about
2 ms plus 1 ms per 32 bytes, so it is for keys and seeds.
`trueRandomAvailable` is false on the web, where browsers blur their timers,
and the call then throws.

`liveEntropy()` (also `lib.rng.live()`) is the continuous form. Feed it
camera frames, audio buffers or any bytes as they arrive:

```dart
final live = lib.liveEntropy(minBitsPerByte: 1.0, requireRct: true);
final report = live.feed(frame.planes.first.bytes, sourceId: 1);
if (!report.accepted) print(report.reason);
if (report.ready) final key = live.generate(32);
final status = live.status();
live.close();
```

Each chunk is assessed under the policy, credited `minEntropyPerByte *
length` bits when it passes and mixed in without credit when it does not,
with the repetition-count run carried across chunks. `generate` draws from
an HMAC-DRBG seeded once 256 credited bits have arrived (`minCreditedBits`)
and reseeded every time that much arrives again; it throws until then.
Chunks below 1024 bytes are mixed but never credited.

## Media on bytes, on every platform

Every file-taking media entry point has a byte-based twin, so a carrier or
a key photo picked in a browser, or held in memory, works the same on the
web as on a phone: `stegoEmbedBytes`, `stegoExtractBytes`,
`stegoCapacityOf`, `stegoInspectBytes`, `stegoDetectHiddenBytes`,
`stegoContentDigestOf`, the keyed and encrypted forms,
`physicalSealBytes` and `physicalOpenBytes`, `hpkeStegoSealBytes` and
`hpkeStegoOpenBytes`, `imageFactorSealBytes` and `imageFactorOpenBytes`,
`entropyFromBytes`, `assessHealthOf`, `keyFromBytes`, `sealWithBytes`,
`openWithBytes`, `suiteSealWithMedia` and `suiteOpenWithMedia`, and
`KeyBytesSource` for a recipe. Each carrier takes its `MediaFormat`, since
the engine dispatches on the container; key media and reference images
need none, as their bytes are hashed as they are.

```dart
final carrier = lib.stegoEmbedEncryptedBytes(photo, MediaFormat.pngImage, secret, key);
final back = lib.stegoExtractDecryptBytes(carrier, MediaFormat.pngImage, key);
```

Every one of them hands the bytes to the engine, which reads key media,
reference images and carriers from memory and returns the carrier it
writes, so nothing reaches a file. The same bytes as a file give the same
deterministic keys, so a seal made on bytes opens from files and the other
way round. The path-taking methods stay as they were.

## Off the main thread

The runner seam moves heavy work to a background isolate natively and to
the engine worker in the browser, where the worker holds its own copy of
the engine. `EngineCallJob` describes one engine entry point by symbol,
with its arguments as plain data (bytes, strings, integers, a scratch file
or an output file) and how it returns, so any entry point can run on a
worker; the asynchronous methods are built on it: `mlDsaKeygenAsync`,
`mlDsaSignAsync`, `slhDsaKeygenAsync`, `slhDsaSignAsync`,
`hybridSigSignAsync`, `suite2SealAsync`, `suite2OpenAsync`,
`stegoEmbedBytesAsync`, `stegoExtractBytesAsync`,
`stegoEmbedEncryptedBytesAsync`, `stegoExtractDecryptBytesAsync`,
`keyFromBytesAsync`, next to the Argon2id ones.

```dart
final sig = await lib.slhDsaSignAsync(message, sk, SlhDsaLevel.fast128, SlhDsaHash.shake);
final carrier = await lib.stegoEmbedEncryptedBytesAsync(photo, MediaFormat.pngImage, secret, key);
```

Each takes a `runner`; the default is `CipherBirdIsolateRunner`, and
`CipherBirdInlineRunner` keeps tests deterministic. Handles such as
sessions and live sources belong to the engine that made them and stay on
the calling thread.

## Tokens

One API covers every token format (`docs/TOKEN_API.md` in the repository).
A format is named by its token header without the trailing dot: `v4.local`
is PASETO v4.local, byte for byte the PASETO specification and checked
against its official vectors, for where another PASETO implementation reads
the token; `cb1.local` and `cb1.public` are cb1, CipherBird's own tokens,
the same shape with BLAKE3 in place of BLAKE2b and, for public tokens, the
Ed25519 + ML-DSA-65 hybrid signature in place of Ed25519, so a signed token
stays unforgeable while either half holds (`docs/CB1_TOKEN.md`). A `.local`
format encrypts under a shared key; a `.public` format signs with the
secret half of a pair and verifies with the public half. `tokenFormats()`
lists what the bundled engine knows, with key sizes and whether the format
is in its profile.

```dart
final formats = lib.tokenFormats();
final k = lib.tokenKeygen('cb1.local');
final token = lib.tokenIssue('cb1.local', k.secretKey, claims, footer: kid, implicit: audience);
final back = lib.tokenAccept('cb1.local', token, k.secretKey, expectedFooter: kid, implicit: audience);
final signer = lib.tokenKeygen('cb1.public');
final signed = lib.tokenIssue('cb1.public', signer.secretKey, claims);
final verified = lib.tokenAccept('cb1.public', signed, signer.publicKey!);
final header = lib.tokenPeekFormat(signed);
final footer = lib.tokenPeekFooter(token);
```

The caller always names the format it expects: a token whose header differs
is `TokenStatus.invalid` before the key is touched, so the header inside a
token never chooses the algorithm. `tokenPeekFormat` and `tokenPeekFooter`
read the header and the footer (the usual place for a key id) without
verifying, for choosing a key; nothing they return is trusted until
`tokenAccept` succeeds. The format-named methods `pasetoV4LocalEncrypt`,
`pasetoV4LocalDecrypt`, `cb1LocalEncrypt`, `cb1LocalDecrypt`,
`cb1PublicSign` and `cb1PublicVerify` remain as the same calls with the
format fixed; all of them live on `lib.tokens` too, and the same tokens are
read and written by the Go binding and by the `cipherbird` package on npm.

```dart
final token = lib.cb1LocalEncrypt(key, claims, footer: kid, implicit: audience);
final claimsBack = lib.cb1LocalDecrypt(token, key, expectedFooter: kid, implicit: audience);
final signer = lib.hybridSigKeygen();
final signed = lib.cb1PublicSign(signer.secretKey, claims);
final verified = lib.cb1PublicVerify(signed, signer.publicKey);
```

Every token-dependent failure throws one `TokenException` with
`TokenStatus.invalid`, so a caller cannot be used as an oracle; a key of the
wrong length is `TokenStatus.argument`, an unknown format name is
`TokenStatus.format` and a format outside the profile is
`TokenStatus.unavailable`. `blake2bKeyed` computes BLAKE2b at a
chosen length, unkeyed or keyed, and `blake2bKeyedInto` fills a buffer.
cb1 is library-native and absent from the bank profile, where the calls
report `TokenStatus.unavailable`; PASETO v4.local is in every profile but
fips.

## P-256 (ES256)

ECDSA over P-256 with SHA-256: the ES256 signature of JSON Web Tokens
(RFC 7518), the one Apple push authenticates a provider with and WebCrypto
peers speak. The secret key is the 32-byte scalar, the public key the
65-byte uncompressed point, and the signature the raw 64-byte `r || s`. The
message is hashed inside the call.

```dart
if (lib.p256Available()) {
  final key = lib.p256PrivateKeyFromPem(p8Text);
  final signature = lib.p256Sign(key.secretKey, signingInput);
  final ok = lib.p256Verify(key.publicKey, signingInput, signature);
}
```

`p256GenerateKey` makes a fresh pair and `p256PublicKey` gives the public
key of a scalar. `p256PrivateKeyFromPkcs8` (DER) and `p256PrivateKeyFromPem`
import an unencrypted PKCS#8 key, the `.p8` file Apple issues, and return
the secret key with the public key derived from it. The import is strict:
trailing bytes, another curve or algorithm, an encrypted key, attributes, a
scalar out of range and an embedded public key that does not belong to the
scalar all throw. Nonces are deterministic (RFC 6979) where the engine's
OpenSSL offers them, which `p256DeterministicNonces()` reports, so signing
draws no randomness. Signatures are not normalised to low `s`, as JWS
allows: a signature is malleable and must not serve as an identifier.
`p256Verify` is false for anything but a 64-byte signature with both halves
in range under a 65-byte point on the curve.

The desktop engines carry the curve, and so does an engine built
against a stock OpenSSL. The web engine is built with a libcrypto trimmed
of elliptic curves, so `p256Available()` is false in the browser and the
other calls throw.

The decisions behind this are in `docs/P256.md` of the repository.

## SecretStream, one chunk at a time

`streamEncrypt` and `streamDecrypt` take every chunk in one list, which
holds the whole message in memory. For a recording, a backup or anything
else that should pass through in constant memory, use the incremental
objects over the same stream (libsodium
`crypto_secretstream_xchacha20poly1305`):

```dart
final enc = lib.secretStreamEncryptor(key);
sink.add(enc.header);
await for (final block in source) {
  sink.add(frame(enc.push(block)));
}
sink.add(frame(enc.finish()));
enc.close();

final dec = lib.secretStreamDecryptor(key, header);
for (final chunk in framedChunks) {
  final opened = dec.pull(chunk);
  out.add(opened.plaintext);
}
if (!dec.isFinished) throw StateError('the stream was truncated');
dec.close();
```

The header is 24 bytes and not secret; every chunk is 17 bytes longer than
its plaintext and carries a tag (`SecretStreamTag.message`, `push`, `rekey`
or `finalChunk`). Chunk boundaries are not hidden, so store each chunk's
length with it. A reader gets a `SecretStreamException` with
`SecretStreamError.invalid` for a chunk that was tampered with, reordered,
duplicated, taken from another stream or cut short, and the state stays
where it was, so only the right next chunk is accepted. The final tag is
what proves the stream was not cut short: when the input ends and
`isFinished` is still false, it was truncated. Pushing or pulling after the
final chunk is `SecretStreamError.finished`, after `close` it is
`SecretStreamError.closed`, and a key that is not 32 bytes or a header that
is not 24 is `SecretStreamError.argument`.

`close` releases the native state and wipes its key; a finalizer does the
same for an object that is dropped without it (certain to run on native
platforms, best effort in the browser). The native copy of the key made at
creation is wiped as soon as the stream state is derived. The objects work
on every platform, the web included, and a stream written here is read by
`StreamDecryptor` of the Go binding and the reverse; `make stream-interop`
checks both directions. The same two calls live on `lib.aead` as
`streamEncryptor` and `streamDecryptor`.

## Calling from many threads

Every call is safe from several isolates and native threads at once, a
process's first calls included. Version 1.5.0 fixed a hang on macOS and
iOS: a thread waiting for one of OpenSSL's locks while a signal reached it
could miss its wakeup and wait forever, which a host that signals its
threads constantly (the Go runtime, a profiler) met within moments. It
affected every call that reaches OpenSSL: P-256, AES-256-GCM,
AES-256-GCM-SIV and the molecular vault, HPKE, X-Wing, ML-KEM, ML-DSA,
SLH-DSA and sntrup761. The engine now does OpenSSL's first-use work once,
holds asynchronous signals back from a thread while it is inside OpenSSL,
and runs OpenSSL's per-thread cleanup with signals blocked when a thread
exits. Results are unchanged byte for byte and the cost is about 0.3
microseconds per call. `docs/P256.md` in the repository has the details
under "Threads".
