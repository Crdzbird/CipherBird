# cipherbird

Native cryptography for Flutter on Android, iOS, macOS, Linux, Windows and
the web.
CipherBird binds its native C++ engine through `dart:ffi`, or through a
WebAssembly build of the same engine in the browser, and ships the compiled
library with the package, so an app gets hashing, authenticated encryption, public-key cryptography,
post-quantum algorithms, hybrid key agreement, sealed messaging, a secure
channel, password hashing, vaults, a keyring, anonymous credentials,
threshold signatures, steganography and tokens from one dependency, with no
platform channels and no setup. The Dart API carries the package name: `CipherBird`, `CipherBirdRecipe`, `CipherBirdRunner`.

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

Supported platforms: Android, iOS, macOS, Linux, Windows and the web, with
the same API and byte-compatible output on all of them. The same code is published for plain
Dart as [cipherbird_dart](https://pub.dev/packages/cipherbird_dart) for
servers, command-line tools, desktop programs and browser apps built with
`dart compile`; both packages are generated from one source tree and expose
the same API.

## Flutter or Dart?

`cipherbird` is the Flutter package. Use it in a Flutter app: it brings the
compiled engine for every target the app can run on and
plugs it into Flutter's build through Swift Package Manager, `jniLibs` and
the plugin's Linux and Windows CMake files.
It is optional everywhere else. A server, a command-line tool or a plain Dart
desktop program should depend on
[cipherbird_dart](https://pub.dev/packages/cipherbird_dart) instead, which
has no Flutter dependency. The two expose the same classes and methods and
run the same test suite; they differ only in how the engine reaches the
program.

| | cipherbird | cipherbird_dart |
|---|---|---|
| Depends on | Flutter SDK, `ffi` and `meta` | `ffi`, `crypto` and `meta` |
| Engine binaries | bundled for Android arm64-v8a and x86_64, iOS device and simulator, macOS and, as WebAssembly, the web; downloaded and checked by the app's build for Linux x64 and arm64 and Windows x64 | bundled for macOS on Apple silicon and, as WebAssembly, the web; one command downloads it for Linux, Windows and Intel macOS |
| How the engine is found | the process image on iOS and macOS, `libcipherbird.so` from `jniLibs` on Android and from the app bundle's `lib/` on Linux, `cipherbird.dll` beside the executable on Windows, the package asset on the web | the package's `native/` directory, located through the program's package configuration; the package asset on the web |
| Startup | none; lazy on first use, and on the web the engine starts loading at plugin registration, gate the first use on `CipherBird.ready` | none; lazy on first use, on the web await `CipherBird.ready` once |
| Build integration | Flutter's plugin tooling, nothing to configure | none needed; `dart run`, `dart test` and `dart compile exe` (pass the library path) |
| Download size | about 20 MB | about 3 MB |
| API, wire formats, tests | identical | identical |

## Install

```bash
flutter pub add cipherbird
```

Nothing else is required. The engine is vendored per platform: a dynamic
`CipherBird` framework through Swift Package Manager on iOS and macOS,
`libcipherbird.so` under `jniLibs` on Android, and a WebAssembly build under
`assets/` for the web. On Linux and Windows the plugin gets the engine during
your app's own `flutter build`, without any step run by hand (see
[Linux and Windows](#linux-and-windows)). libsodium, liboqs, OpenSSL libcrypto, blst,
secp256k1 and BLAKE3 are linked into it statically, so no system library is
needed.

| Platform | Minimum |
|---|---|
| Android | API 24, arm64-v8a and x86_64 |
| iOS | 15.0, arm64 device and arm64 simulator |
| macOS | 12.0, Apple silicon, Swift Package Manager |
| Linux | x64 and arm64, glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36 and later); see [Linux and Windows](#linux-and-windows) |
| Windows | 10 or 11, x64; see [Linux and Windows](#linux-and-windows) |
| Web | any browser with WebAssembly; `flutter build web` and `flutter build web --wasm`; see [Web](#web) |

One await at startup, the same on every platform:

```dart
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await CipherBird.preload();
  runApp(const MyApp());
}
```

On Android, iOS, macOS, Linux and Windows the call returns immediately: the library opens
synchronously on first use, so skipping it is also fine there. In the
browser the plugin registration starts downloading the WebAssembly engine
before `main` runs, and `preload` joins that download, so the await covers
only whatever transfer time is left. Code that runs later and only needs to
wait can await `CipherBird.ready`, the same future.

On the web, run this once from the app root (idempotent; `--remove` takes
the tag out again):

```bash
dart run cipherbird:web_setup
```

It adds the engine script to `web/index.html` with the Subresource
Integrity digest of the bundled file (`integrity="sha384-..."
crossorigin="anonymous"`), so the download starts in parallel with
Flutter's bootstrap and the browser refuses an engine whose bytes differ
from the ones the package was built with. The Dart loader and its worker
apply the same digests to everything they fetch. Rerun the command after
upgrading the package to refresh the digest; to add the tag by hand, take
the digest from `lib/src/engine_integrity.dart`.

The await itself can be dropped on the web as well, as an opt-in:

```bash
dart run cipherbird:web_setup --boot
flutter build web --dart-define=CIPHERBIRD_PAGE_ENGINE=true
```

`--boot` adds `cipherbird_boot.js`, which instantiates the engine as soon
as it arrives, and the define makes the package adopt that engine
synchronously: `CipherBird.instance` works from the first line of `main`
and `await CipherBird.preload()` returns at once if you keep it. This is
off by default because adopting the engine means trusting the
`self.cipherbirdEngine` global, that is, every script running on the page;
turn it on only for pages whose scripts you control. Without the define,
`preload` always loads the engine itself through the digest-checked path,
and a direct `CipherBird.instance` before it completes throws a
`StateError` that says to await it.

## Linux and Windows

A Flutter desktop app gets the engine with nothing run by hand: add the
dependency, then `flutter build linux`, `flutter build windows` or
`flutter run`. The plugin is an FFI plugin on both. Its `linux/` and
`windows/` CMake (both include `cmake/cipherbird_engine.cmake`) hand one
library to the Flutter tool, which copies it into the app:

| | Linux | Windows |
|---|---|---|
| Where the app gets it | `build/linux/<arch>/<mode>/bundle/lib/libcipherbird.so` | `build/windows/x64/runner/<Mode>/cipherbird.dll` |
| How Dart opens it | `DynamicLibrary.open('libcipherbird.so')`, from the bundle's `lib/` | `DynamicLibrary.open('cipherbird.dll')`, from the executable's directory |

### Where the engine comes from

One rule, decided by what the package directory is:

- **Inside a CipherBird checkout** (a `path:` dependency on this repository,
  or a `git:` dependency, which pub clones whole): the engine is built from
  that checkout during the Flutter build, by `scripts/linux/build_so.sh` or
  `scripts/windows/build_dll.sh`, as a CMake custom command that reruns only
  when an engine source changes. The dependencies come from the tarballs and
  the blst commit pinned in `scripts/lib/`, each checked against its SHA-256.
  The first build compiles them (about 10 minutes); later builds reuse them.
- **From pub.dev** (no sources beside the package): the engine is the
  asset of the GitHub release that `desktop_engines.release` names
  (`libcipherbird-linux-x64.so`, `libcipherbird-linux-arm64.so`,
  `cipherbird-windows-x64.dll`), downloaded once into the app's build
  directory. It is used only when its SHA-256 equals the one this package
  pins in `desktop_engines.sha256`; any other content is deleted and the
  build stops with an error that names both hashes. A cached copy is checked
  again on every build.

`CIPHERBIRD_ENGINE=source` or `CIPHERBIRD_ENGINE=download` (environment
variable or CMake variable) overrides the rule, for example to use the
pinned release engine from a checkout. `CIPHERBIRD_ENGINE_BASE_URL` points
the download at a mirror or a `file://` directory; the pinned SHA-256 still
decides.

Why this design: a source checkout already holds the exact sources, so
building them keeps a path dependency in step with the code it sits in (a
downloaded engine could lag the Dart API by one release), and a pub.dev
package holds no binary at all, so nothing hand-built can reach an app. The
pins are written from a CI run, not from a workstation: the Engines workflow
builds the Linux engines on Ubuntu 22.04 (x64 and arm64) and the Windows
engine on Windows Server 2025 with MSYS2, attests each one, and runs the
desktop known answers and the full plugin suite against it on its own
operating system. `scripts/release/import_engines.sh <run-id>` records that
run's engines in `desktop_engines.sha256` and `desktop_engines.run`, and the
Release workflow attaches exactly those files to the tag after checking
their attestations and pins, together with `SHA256SUMS`, its Sigstore
signature and SLSA provenance. CMake rather than a Dart build hook: the
Flutter tool bundles a desktop FFI plugin's libraries from its CMake, so
this needs no experimental Flutter feature and works with the stable
toolchain. A build hook would be the better home once native assets are
stable in Flutter.

### What each machine needs

- **End-user machine, Linux.** glibc 2.35 or newer on x64 or arm64 (Ubuntu
  22.04, Debian 12, Fedora 36 and later; the release engine is built on
  Ubuntu 22.04), plus what any Flutter Linux app needs (GTK 3). libstdc++,
  libgcc, OpenSSL, libsodium, liboqs, blst, secp256k1 and BLAKE3 are linked
  into the library, so nothing else is installed; `build_so.sh` refuses a
  library that needs anything beyond glibc.
- **End-user machine, Windows.** Windows 10 or 11 on x64. The DLL links
  libstdc++, libgcc and winpthread statically and imports only system DLLs:
  `KERNEL32`, `ADVAPI32`, `CRYPT32`, `USER32`, `WS2_32` and the
  Universal C Runtime (`api-ms-win-crt-*`, part of Windows 10 and later).
  No Visual C++ redistributable is needed. There is no Windows arm64
  engine; an arm64 app build stops with a CMake error that says so, and
  Windows on Arm runs x64 apps under emulation.
- **Build machine, pub.dev dependency.** Only what Flutter requires for the
  target (on Linux `clang cmake ninja-build pkg-config libgtk-3-dev`, on
  Windows Visual Studio with the C++ desktop workload) and HTTPS access to
  github.com for the one download, which is cached in the build directory.
- **Build machine, path or git dependency.** The Flutter requirements above
  plus the engine toolchain:
  - Linux: `build-essential cmake ninja-build autoconf automake libtool
    pkg-config perl git curl`, with CMake 4.1 or newer
    (`pip install 'cmake>=4.1,<5'` where the distribution ships an older
    one). The engine is built for the host architecture; a cross build
    (`--target-platform linux-arm64` on x64) stops with an error that
    suggests `CIPHERBIRD_ENGINE=download`.
  - Windows: MSYS2 at `C:\msys64` (or `MSYS2_ROOT`) with, in its shell,
    `pacman -S mingw-w64-ucrt-x86_64-toolchain mingw-w64-ucrt-x86_64-cmake
    mingw-w64-ucrt-x86_64-ninja autoconf automake libtool make perl git`.
    The plugin runs `build_dll.sh` in the UCRT64 environment
    (`CIPHERBIRD_MSYSTEM` changes it).

The engine is the desktop build, so P-256 (ECDSA, `p256*`) is in it, as on
macOS. Hardware-backed keys have no module on Linux and Windows
(`HardwareKeyException` with code `unsupported`), and `DeviceFips.platform()`
reports `unsupported` unless the loaded engine is the fips profile. Outside
release builds `CIPHERBIRD_LIBRARY` still overrides the library path, as on
the other platforms.

### Tests

`test/desktop_engine_test.dart`, `test/desktop_kat_test.dart` and
`test/desktop_aes_gcm_test.dart` run known answers (SHA-256, RFC 4231,
BLAKE3, RFC 8032, NIST ACVP ML-KEM-768 and ML-DSA-65, GCM test cases 13 and
14) through the engine `CIPHERBIRD_LIBRARY` names, check that it
exports every function of the C header, and check that the package pins an
engine for the host. `test/cmake/engine_resolver_test.cmake` checks the
download path with a real engine file: the pinned file is accepted and
cached, a tampered download or cache is refused and removed, and an
unpinned asset stops the build.

```bash
CIPHERBIRD_LIBRARY=/path/to/libcipherbird.so flutter test test/desktop_engine_test.dart test/desktop_kat_test.dart test/desktop_aes_gcm_test.dart
```

```bash
cmake -DENGINE=/path/to/libcipherbird.so -DWORK=/tmp/cipherbird-resolver -P test/cmake/engine_resolver_test.cmake
```

The Engines workflow runs both on each engine's own operating system, with
`test/desktop_aes_gcm_test.dart` and the full plugin suite against it. It
also builds the example app with `flutter build linux` (Ubuntu 22.04, x64
and arm64) and `flutter build windows` (Windows Server 2025) twice: once
building the engine from source inside the Flutter build, and once on the
pub.dev path (`CIPHERBIRD_ENGINE=download`, the pinned engines served from a
local directory, no engine toolchain installed), checking that the app
carries exactly the pinned file. The example's integration tests then run on
that desktop.

## Quick start

```dart
import 'package:cipherbird/cipherbird.dart';

final key = SymmetricKey.generate();
final box = key.encryptText('meet at dawn');
final back = key.decryptText(box);

final signer = SigningKey.generate(algorithm: SignatureAlgorithm.hybrid);
final signature = signer.signText('release 1.0.0');
final valid = signer.verifyKey.verifyText('release 1.0.0', signature);

final me = KemKeyPair.generate();
final blob = KemKeyPair.encryptTextFor(me.publicKey, 'for your eyes only');
final plain = me.decryptText(blob);
```

The easy-mode classes make the safe choice for you: the key-committing AEAD,
Argon2id for passphrases, HKDF for sub-keys and the post-quantum hybrid
signature. To stretch a passphrase into a key:

```dart
final salt = CipherBird.instance.easy.randomBytes(16);
final key = SymmetricKey.fromPassphrase('correct horse battery staple', salt: salt);
final databaseKey = key.derive('database');
```

Store the salt next to the data; it is not secret. The same passphrase and
salt always give the same key.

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
https://pub.dev/documentation/cipherbird/latest/

## Easy mode

Every class exposes its raw bytes and can be rebuilt from them, so moving
between the easy classes and the full API costs nothing.

| Class | Create | Use | Underneath |
|---|---|---|---|
| `SymmetricKey` | `generate()`, `fromBytes`, `fromHex`, `fromBase64`, `fromPassphrase(salt:)` | `encrypt`, `decrypt`, `encryptText`, `decryptText`, `derive(purpose)`, `asKeySource`, `destroy()` | key-committing AEAD, HKDF-SHA256, Argon2id |
| `SigningKey` | `generate(algorithm:)`, `fromBytes` | `sign`, `signText`, `verifyKey`, `scheme` | Ed25519, or Ed25519 plus ML-DSA-65 |
| `VerifyKey` | `fromBytes`, `fromHex` | `verify`, `verifyText`, `scheme` | |
| `KemKeyPair` | `generate()`, `fromBytes` | `encapsulate`, `decapsulate`, `encryptFor`, `decrypt`, `encryptTextFor`, `decryptText` | X25519 plus ML-KEM-768, HKDF, committing AEAD |
| `Identity` | `lib.easy.identity(tier)` | `sealText`, `openText`, `seal`, `open`, streaming sealers and openers | Flagship or Fortress sealed messaging |

`lib.easy` holds the factories plus the small utilities every app needs:

| Utility | Returns |
|---|---|
| `hashPassword(password)` | an Argon2id PHC string to store |
| `verifyPassword(password, phc)` | whether the password matches |
| `randomBytes(n)`, `randomHex(n)` | bytes from the OS CSPRNG |
| `token()` | a URL-safe random token with 32 bytes of entropy |
| `sha256Hex(text)` | the digest as hex |
| `symmetricKeyFromPassphraseAsync`, `hashPasswordAsync`, `verifyPasswordAsync` | the Argon2id operations on a worker |

Strings and bytes convert in place:

| Expression | Result |
|---|---|
| `'text'.bytes` | UTF-8 bytes |
| `'ab12'.hexBytes`, `'aGk='.base64Bytes` | decoded bytes |
| `bytes.hex`, `bytes.base64`, `bytes.base64Url`, `bytes.text` | encoded strings |
| `bytes.constantTimeEquals(other)` | comparison that does not leak the first mismatch |
| `bytes.concat(other)`, `bytes.wipe()`, `list.u8` | join, zero, convert |

## Full API

All of the engine's operations are reachable on `CipherBird`, flat or through
grouped views that keep autocomplete usable. Every operation takes and
returns `Uint8List`, throws on failure and never returns partial data.

```dart
final lib = CipherBird.instance;
final digest = lib.hash.sha256('abc'.bytes);
final pair = lib.pq.hybridKem.keygen();
final (ciphertext, shared) = lib.pq.hybridKem.encapsulate(pair.publicKey);
final opened = lib.pq.hybridKem.decapsulate(ciphertext, pair.secretKey);
```

| Group | Operations |
|---|---|
| `lib.hash` | SHA-256, SHA-512, BLAKE2b, BLAKE3 hash, keyed, derive key and incremental hasher, HMAC with constant-time verify, HKDF extract, expand and derive, Argon2id hash, verify and derive |
| `lib.aead` | XChaCha20-Poly1305, AES-256-GCM, committing AEAD, SecretStream, key generation |
| `lib.asym` | Ed25519 keys, sign, verify; X25519; boxes and sealed boxes |
| `lib.pq` | `mlKem`, `mlDsa`, `slhDsa`, `hybridKem`, `hybridSig`, `sntrup`, X-Wing |
| `lib.sealed` | identities, seal, open, streaming, envelope inspection, recipient matching |
| `lib.channel` | Noise XX handshake and transport with re-entrant decryption by counter |
| `lib.session` | post-quantum forward-secret session ratchet, version 1 and the authenticated Session v2 |
| Suite v2, `fips*` | recipient-bound signed envelopes; the engine's FIPS Provider layer |
| `lib.hpke` | HPKE in all four modes, single-shot and context forms, with DHKEM(X25519), ML-KEM-768 or X-Wing |
| `lib.opaque`, `lib.oprf` | OPAQUE password login and the OPRF it builds on |
| `lib.bbs` | BBS signatures, selective disclosure, pseudonyms, blind issuance |
| `lib.frost`, `lib.ecvrf`, `lib.bls` | threshold Ed25519, verifiable random function, BLS12-381 |
| `lib.vault`, `lib.keyring` | symmetric and asymmetric vaults, MolecularVault, keyrings |
| `lib.suite`, `lib.composed` | one-call combinations: post-quantum messages, threshold vaults, file-as-key vaults, physical-media seals, HPKE into a carrier |
| `lib.entropy`, `lib.stego`, `lib.rng` | media entropy and health, DRBG, Fortuna, steganography, forward error correction |
| `lib.chain` | Keccak-256, secp256k1 sign and recover, EVM addresses |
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

`SecurityProfile` moves every parameter together so a maximal KEM is never
paired with an interactive KDF.

| Profile | KEM | Signature | Sealed tier | AEAD cascade | Argon2id |
|---|---|---|---|---|---|
| `balanced` | ML-KEM-768 | ML-DSA-65 | Flagship | XChaCha20-Poly1305 | 2 passes, 64 MiB |
| `high` | ML-KEM-768 | ML-DSA-65 | Flagship | XChaCha20-Poly1305, AES-256-GCM | 3 passes, 256 MiB |
| `maximum` | ML-KEM-1024 | ML-DSA-87 | Fortress | XChaCha20-Poly1305, AES-256-GCM, key-committing | 4 passes, 512 MiB |

`CipherBirdRecipe` composes a key source, the cascade, an optional signature,
optional forward error correction and an optional steganographic carrier into
one self-describing envelope:

```dart
final recipe = lib
    .maximumSecurity()
    .withPassphrase('correct horse battery staple')
    .signedBy(identity.secretKey, algorithm: SignatureAlgorithm.hybrid)
    .verifiedBy(identity.publicKey);
final envelope = recipe.seal(secret);
final back = recipe.open(envelope);
```

| Method | Effect |
|---|---|
| `withKey`, `withPassphrase`, `withKeyFile`, `withKeySource` | where the 32-byte root key comes from |
| `withLayers`, `addLayer` | the AEAD cascade, innermost first |
| `signedBy`, `verifiedBy`, `signedWith`, `verifiedWith` | sign the plaintext before encryption |
| `withFec` | repetition or Hamming error correction on the envelope |
| `argon2Cost` | override the passphrase stretching cost |
| `seal`, `open`, `sealIntoCarrier`, `openFromCarrier`, `describe` | run it, or print the configuration for review |

Whatever the configuration, each layer gets its own HKDF-derived key, the
header is authenticated by every layer, the order sign, encrypt, correct,
conceal is fixed, and any failure throws before data is returned.

## Bring your own parts

Three bases can be subclassed, and the built-ins subclass the same ones.

| Base | Built-ins | Register |
|---|---|---|
| `ProtectionLayer` | `xchacha20Poly1305`, `aes256Gcm`, `committing`, `molecular` | `ProtectionLayer.register(layer)` on both sides |
| `CascadeLayer` | | subclass it to mix several layers, built-in or custom, into one; cascades nest |
| `KeySource` | `RawKeySource`, `PassphraseKeySource`, `KeyFileSource` | `recipe.withKeySource(source)` |
| `SignatureScheme` | `Ed25519Signature`, `HybridSignature` | `recipe.signedWith(scheme)`, `recipe.verifiedWith(scheme)` |

```dart
final class BeltAndBraces extends CascadeLayer {
  const BeltAndBraces()
      : super(id: 201, wireName: 'belt-and-braces', layers: const [
          ProtectionLayer.xchacha20Poly1305,
          ProtectionLayer.aes256Gcm,
          ProtectionLayer.committing,
        ]);
}
```

Ids 0 to 127 are reserved and enforced, a key source must return exactly 32
bytes, a layer never chooses its own key, and the wire name feeds the key
derivation, so a mismatched implementation fails the authentication tag
instead of producing garbage.

## Off-thread work

Argon2id at 64 MiB takes a noticeable fraction of a second. The asynchronous
twins hand the work to a `CipherBirdRunner` as a `CipherBirdJob`, a plain
data description of the call. `CipherBirdIsolateRunner`, the default, runs
the job on a background isolate natively and in a dedicated web worker in
the browser, where a second copy of the engine answers jobs by message so the
page never blocks. `CipherBirdInlineRunner` runs jobs on the calling thread
for tests:

```dart
final key = await lib.easy.symmetricKeyFromPassphraseAsync('pw', salt: salt);
final phc = await lib.easy.hashPasswordAsync('hunter2');
final ok = await lib.easy.verifyPasswordAsync('hunter2', phc);
```

Jobs below the runner's cost threshold (2048 by default) stay inline. Your
own heavy call can become a job too: extend `CipherBirdJob`, implement
`execute` with the synchronous API, and pass it to `runner.run`. Natively
that is all; in the browser the worker script also needs a handler for the
job's `op` name, so custom jobs are isolate-only there.

Everything else is fast enough to call on the UI isolate; the figures below
say how fast.

## Hardware-backed keys

`package:cipherbird/cipherbird_hardware.dart` puts the possession factor
in the platform key module: the Secure Enclave on iOS and macOS, and the
Android Keystore, in StrongBox when the device has one and otherwise in the
trusted execution environment (the fallback is reported in `backing`, never
silent). The key never leaves the module. It wraps a keyring slot, so the
keyring master is recoverable only through the module, and a key created
with `biometric: true` unwraps only after the user passes the system
biometric prompt (`LAContext` on Apple, `BiometricPrompt` with a
`CryptoObject` on Android).

```dart
import 'package:cipherbird/cipherbird.dart';
import 'package:cipherbird/cipherbird_hardware.dart';

final key = await HardwareKey.create('bank-possession', biometric: true);
final lib = CipherBird.instance;
final kr = lib.keyringCreate();
await lib.keyringAddHardwareSlot(kr, key);
final envelope = lib.keyringSerialise(kr);

final loaded = lib.keyringDeserialise(envelope);
final master = await lib.keyringUnlockWithHardware(loaded, key, reason: 'Open your vault');
master.wipe();
```

Attestation is for your server: `key.attest(challenge)` returns an App
Attest attestation object (Apple) computed over
`SHA-256(challenge || enclave public key)`, or the Android key attestation
certificate chain of a companion EC key generated with the challenge at the
same security level. The documents are returned to the app and are not
stored in the keyring envelope. Envelopes with a hardware slot carry
version 2, which earlier package versions refuse to parse.

Not every environment has a module: the iOS simulator uses a software key
and reports `HardwareBacking.software`, App Attest is unavailable there,
emulators land in the TEE, and the browser and the pure Dart package have
no key module at all (`HardwareKeyException` with code `unsupported`).
Requires Android 9 (API 28) for hardware keys and biometric gating.
On macOS the Secure Enclave key lives in the data protection keychain,
which requires the host app to be signed with a Team ID (an ad-hoc or
"sign to run locally" build fails with `errSecMissingEntitlement`,
status -34018).
In the browser `HardwareKey` is a non-extractable AES-256-GCM key made by
WebCrypto and kept in IndexedDB: script on the origin can use it but never
read its bytes, so a keyring slot at rest is wrapped by a key that cannot
be exported. It is not a secure element, has no biometric gate and no
attestation, and `backing` reports `HardwareBacking.browser`.

## Validated modules

`package:cipherbird/cipherbird_fips.dart` performs the approved operations
(SHA-2, HMAC, HKDF, PBKDF2, DRBG, AES-256-GCM, P-256 ECDH and ECDSA) inside
the module the platform already validated, so a regulated app keeps them in a
CMVP boundary on every platform it ships to: Apple corecrypto behind
CryptoKit on iOS and macOS, the Android platform providers on Android, and
the OpenSSL FIPS Provider (certificate #5586) when the engine was built as
the fips profile.

```dart
final fips = DeviceFips.platform();
final info = await fips.module();
final tag = await fips.hmac(FipsHash.sha256, key, message);
```

`module()` reports what served the calls so the app can refuse a device
whose provider is not the expected one. On Android the HKDF and PBKDF2
loops run in the app around the provider's HMAC and are reported as
composed. In the browser the same facade runs on WebCrypto, the
platform's own crypto, with the same wire formats, and `module()` states
that it is not a validated module as exposed to pages. Flutter only. The
same operations are on the engine as the `fips*` family when the engine was
built with `CIPHERBIRD_PROFILE=fips`; on the bundled engine `fipsAvailable`
is false.

## Web

The same package runs in the browser. The engine is compiled to WebAssembly
with Emscripten and ships inside the package as `assets/cipherbird.js` and
`assets/cipherbird.wasm`, about 3 MB, fetched once when the app starts. The
Dart API is identical. Browsers only compile a module of that size
asynchronously, so there are two ways to run:

- **By default** the plugin registration starts the download before
  `main`, every file is checked against its integrity digest, and
  `await CipherBird.preload()` in `main` waits for the compilation; the
  await is required in this setup.
- **With `web_setup --boot` and `--dart-define=CIPHERBIRD_PAGE_ENGINE=true`**
  the page instantiates the engine while Flutter bootstraps and the package
  adopts it synchronously, so no await is needed; see Install for what that
  trusts.

The browser build is not approved for long-lived keys or card data, and
`CipherBird.requireApprovedFor` fails closed for them on the web. The
engine's linear memory is readable by every script on the page, so a key
that outlives one operation, or cardholder data at rest, belongs on the
native platforms (where the package wipes its native copies on free and
`SecretBytes` gives key material a definite end of life). Use the web
build for session-scoped operations.

The engine is found at the package asset path. To serve it from somewhere
else, call `CipherBird.preload(library:
'https://cdn.example.com/engine/cipherbird.js')` (the `.wasm` file is fetched
from the same directory) or set the `CIPHERBIRD_LIBRARY` compile-time
define. Both `flutter build web` and `flutter build web --wasm` are
supported; the test suite runs under both.

What differs in the browser:

- Envelopes, signatures and keys are byte-compatible with every other
  platform. A message sealed in the browser opens on a phone or a server and
  the other way round.
- There are no isolates, so `CipherBirdIsolateRunner` uses a web worker
  instead: `assets/cipherbird_worker.js` loads a second copy of the engine
  and runs every job off the main thread, the Argon2id ones and any
  `EngineCallJob` behind the asynchronous methods. The worker is spawned
  through a blob when the engine loads, which a strict Content Security
  Policy must allow (`worker-src blob:`).
- The browser has no filesystem, so the methods that take a file path
  (media entropy from a file, key files, suite calls with a file,
  steganography carriers on disk) have byte-based twins that work there;
  see "Media on bytes" below.
- `DeviceFips` runs on WebCrypto, the browser's own crypto; `module()`
  states that it is not a validated module as exposed to pages.
- AES-256-GCM uses OpenSSL's portable implementation because WebAssembly has
  no AES instructions. Output is byte-identical to the hardware path.
- 64-bit integer parameters are exact up to 2^53.

`dart run cipherbird:web_setup --check` reads the page and reports what it has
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

## How it compares

The pub.dev packages below each cover part of the same job. The first table
is about scope; the second is measured.

| | cipherbird | pointycastle 4.0 | cryptography 2.9 | crypto 3.0 | sodium 3.x |
|---|---|---|---|---|---|
| Implementation | C++ engine over `dart:ffi` | pure Dart | pure Dart, native through a companion package on some platforms | pure Dart | libsodium over `dart:ffi` |
| Hashing | SHA-2, BLAKE2b, BLAKE3, Keccak, HMAC, HKDF | SHA-2, SHA-3, BLAKE2b, HMAC, HKDF | SHA-2, BLAKE2, HMAC, HKDF | SHA-2, HMAC | SHA-2, BLAKE2b |
| AEAD | XChaCha20-Poly1305, AES-256-GCM, key-committing, streaming | ChaCha20-Poly1305, AES-GCM | ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM | none | XChaCha20-Poly1305, AES-GCM, streaming |
| Password hashing | Argon2id | Argon2 | Argon2id | none | Argon2id |
| Post-quantum | ML-KEM, ML-DSA, SLH-DSA, sntrup761, hybrids | none | none | none | none |
| Signatures | Ed25519, hybrid, BLS, secp256k1, P-256 | ECDSA, RSA | Ed25519; ECDSA in browsers only | none | Ed25519 |
| Protocols | sealed messaging, Noise XX, HPKE, OPAQUE, OPRF, BBS, FROST, VRF, ratchet | none | none | none | sealed boxes |
| Vaults, keyring, steganography, media entropy | yes | no | no | no | no |
| Safe-default layer | easy mode, profiles, recipes | no | partial | no | partial |
| Same wire format in other languages | nine other languages, verified | no | no | no | libsodium compatible |
| Web | yes, the same engine as WebAssembly | yes | yes | yes | yes |
| License | MIT | MIT | MIT | BSD-3-Clause | LGPL-3.0 |

Choose a pure-Dart package when a few kilobytes of download matter more than
throughput. Choose cipherbird when speed, post-quantum
readiness, higher-level protocols or cross-language compatibility matter.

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
  back. The throughput rows include that cost; the public-key rows are pure
  compute and show the larger gap.
- The cryptography package runs pure Dart on the Dart VM here. Its companion
  `cryptography_flutter` reaches platform APIs on some targets, which this
  harness does not measure.
- pointycastle's AES-GCM is a pure-Dart table implementation with no
  hardware acceleration, which is where its figure comes from.
- There is no pure-Dart ML-KEM in these packages, so the post-quantum rows
  show what the native engine delivers on its own.

Size of the engine in an app, per platform (version 2.0.1):

| Platform | Engine |
|---|---|
| Android arm64-v8a | 4.2 MB |
| Android x86_64 | 5.5 MB |
| iOS arm64 | 3.3 MB |
| macOS arm64 | 4.1 MB |
| Linux x64 | 6.7 MB |
| Linux arm64 | 5.2 MB |
| Windows x64 | 8.0 MB |
| Web | 3.0 MB, about 0.9 MB on the wire with Brotli |

That is the native library: libsodium, liboqs with every parameter
set the package exposes, OpenSSL libcrypto, blst, secp256k1 and BLAKE3
linked into one binary per platform.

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
format fixed; all of them live on `lib.tokens` too.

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

The macOS, Linux and Windows engines carry the curve. The Android, iOS and web engines are
built with a libcrypto trimmed of elliptic curves, so `p256Available()` is
false there and the other calls throw; on those devices the platform's own
P-256 is reached through `DeviceFips` (see [Validated modules](#validated-modules)).

The decisions behind this are in `docs/P256.md` of the repository.

## Interoperability

Every binding of the same engine (Go, Node, Swift, Java, Kotlin, Python, Ruby, Rust,
.NET and the two Dart packages) wraps the same C ABI and uses the library's
own wire formats, so what one seals another opens. The two Dart packages, Node
and Go wrap nearly the whole engine: vaults, sealed envelopes, keyrings, and
PASETO v4.local and cb1 tokens move between them unchanged. The others wrap
less, as their READMEs list, and all of them have recipes except the Android
library. `make recipe-interop` in the repository seals five recipe
configurations in each language and opens them in every other one, 72 pairs.
The Node binding is the `cipherbird` package on npm.

## Example and playground

The [example](example) is a showcase with one screen per capability
(overview and approvals, primitives, post-quantum, envelopes, hardware keys,
the validated module), each row a live check, plus a Play tab of
interactive playgrounds: hashes and MACs, symmetric encryption with a bit
flip, signatures, HPKE with a chosen KEM, Suite v2 with Bob and Carol, a
Session v2 chat with Mallory, hardware keys and the validated module. Its
integration tests run every section and press every button on a device.

The [playground](playground) is the earlier single-screen app: encrypt,
corrupt and decrypt text with the committing AEAD, sign and verify with the
hybrid signature, encrypt to a hybrid KEM public key and hash a passphrase
with Argon2id on a worker.

## Package structure

`lib/src` follows one declaration per file with a limit of 100 lines, no
`else` branches, no inline comments, `final` classes and `const factory`
redirects; `test/conventions_test.dart` enforces it. Large extensions are
split into named chunks such as `CipherBirdHybridKem` or
`CipherBirdRecipeSealing`, all re-exported by the barrel. The pure-Dart package
is generated from this one with `scripts/sync_dart_package.sh`.

`lib/src/platform/native` holds dart:ffi, the library loader and the isolate
runner; `lib/src/platform/web` holds the same surface over the WebAssembly
engine (pointers, allocation, struct views and the symbol registry, the last
two generated from the C header by `scripts/web/gen_dart.py`). The root
library picks one with a conditional import, so the API layer is written
once.

## Maintaining the binaries

The Android, Apple and web engines are committed and published with the
package; the Linux and Windows ones are release assets pinned in
`desktop_engines.sha256`. They go stale after any C ABI change because the Dart side resolves every symbol, so
a stale binary fails at load. Rebuild from the repository root:

```bash
bash scripts/android/build_all.sh arm64-v8a x86_64
cp build/android/arm64-v8a/libcipherbird_c.so android/src/main/jniLibs/arm64-v8a/libcipherbird.so
cp build/android/x86_64/libcipherbird_c.so android/src/main/jniLibs/x86_64/libcipherbird.so
make ios
rm -rf ios/cipherbird/CipherBird.xcframework macos/cipherbird/CipherBird.xcframework.zip
cp -R CipherBird.xcframework ios/cipherbird/CipherBird.xcframework
ditto -c -k --keepParent CipherBird.xcframework macos/cipherbird/CipherBird.xcframework.zip
```

The Linux engine is built natively on each architecture (Ubuntu 22.04 or
the oldest distribution the apps support) and the Windows engine is
cross-compiled with mingw-w64 from macOS or Linux
(`brew install mingw-w64` or `apt-get install mingw-w64`, POSIX thread
model). Both use the same hash-pinned sources as the other engines and
check that exactly the C ABI is exported and that no non-system library is
needed. They are not copied into the package; point `CIPHERBIRD_LIBRARY` at
one to test it:

```bash
bash scripts/linux/build_so.sh
bash scripts/windows/build_dll.sh
```

The release imports all of them, attested, from an Engines workflow run
with `scripts/release/import_engines.sh <run-id>`.

Then check the symbol count against the header, and run the consumer proof,
which installs the exact archive as a hosted package in a fresh app and runs
this package's tests on a device:

```bash
grep '^CRYPTO_API' bridge/cipherbird_c.h | grep -vc _for_testing
nm -gU ios/cipherbird/CipherBird.xcframework/ios-arm64/CipherBird.framework/CipherBird | grep -c ' T _cipherbird_'
make flutter-consumer DEVICE=macos
```

The WebAssembly engine is rebuilt with Emscripten from the same sources and
bundled into both packages:

```bash
make web-engine
make web-bundle
make flutter-web-test
```

The iOS simulator slice is arm64 only. A generic
`flutter build ios --simulator` also tries x86_64 and fails; exclude that
architecture for the simulator in the consuming app or add a universal slice.

## Engine

The engine is a C++20 core with a
pure C ABI of 391 functions, bindings for ten languages, a custom test runner
with known-answer tests from the official sources, and a cross-language
conformance harness. Its repository holds the build, the tests, the
benchmark and the design notes. Everything is MIT licensed; the vendored
dependencies are BSD, MIT, Apache or public domain. The license requires that
the copyright notice, which credits the author Crdzbird, is kept in every
copy or substantial portion of this software.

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
