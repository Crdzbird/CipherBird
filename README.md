# CipherBird

![CipherBird: post-quantum cryptography in C++20, one engine behind every binding](docs/brand/banner.png)

[![Release](https://img.shields.io/github/v/release/Crdzbird/CipherBird?label=release)](https://github.com/Crdzbird/CipherBird/releases/latest)
[![cipherbird on pub.dev](https://img.shields.io/pub/v/cipherbird.svg?label=cipherbird)](https://pub.dev/packages/cipherbird)
[![cipherbird_dart on pub.dev](https://img.shields.io/pub/v/cipherbird_dart.svg?label=cipherbird_dart)](https://pub.dev/packages/cipherbird_dart)
[![cipherbird on npm](https://img.shields.io/npm/v/cipherbird.svg?label=npm)](https://www.npmjs.com/package/cipherbird)
[![CipherBird on NuGet](https://img.shields.io/nuget/v/CipherBird.svg?label=nuget)](https://www.nuget.org/packages/CipherBird)
[![cipherbird-jvm on Maven Central](https://img.shields.io/maven-metadata/v?metadataUrl=https%3A%2F%2Frepo1.maven.org%2Fmaven2%2Fio%2Fgithub%2Fcrdzbird%2Fcipherbird-jvm%2Fmaven-metadata.xml&label=cipherbird-jvm)](https://central.sonatype.com/artifact/io.github.crdzbird/cipherbird-jvm)
[![cipherbird-android on Maven Central](https://img.shields.io/maven-metadata/v?metadataUrl=https%3A%2F%2Frepo1.maven.org%2Fmaven2%2Fio%2Fgithub%2Fcrdzbird%2Fcipherbird-android%2Fmaven-metadata.xml&label=cipherbird-android)](https://central.sonatype.com/artifact/io.github.crdzbird/cipherbird-android)
[![Go reference](https://pkg.go.dev/badge/github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird.svg)](https://pkg.go.dev/github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird)
[![License MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> A C++20 cryptography library covering classical, post-quantum, hybrid, and
> blockchain primitives behind a single C ABI, published as ready-to-use
> packages for Flutter, Dart, Node.js, Java, Kotlin, Android, Swift, .NET and
> Go.

Single include on the C++ side. The published packages bring the native
engine with them and load it automatically. Built on vetted
upstreams (libsodium, liboqs, blst, OpenSSL libcrypto, BLAKE3, libsecp256k1) and
wrapped in misuse-resistant high-level constructions (Vault, **MolecularVault**,
Keyring, hybrid KEM/signatures, committing AEAD, Noise XX). Every binding wraps
the **same** native core, so a value sealed in one language opens byte-for-byte
in another.

```cpp
#include <cipherbird/cipherbird.hpp>
```

**Try it in your browser:** [crdzbird.github.io/CipherBird](https://crdzbird.github.io/CipherBird/)
runs the WebAssembly engine with a tour of every capability (104 working demos,
each with the cases that matter), an explorer that calls any C ABI function
by hand, and the Flutter showcase. The site's source is in [`site/`](site/README.md).

---

## Packages

Each package wraps the same engine. The badges above show the newest published
version of each; a package is published only when it changes, so the numbers
can differ.

| For | Package | Install | Platforms |
|---|---|---|---|
| Flutter | [cipherbird](https://pub.dev/packages/cipherbird) | `flutter pub add cipherbird` | Android, iOS, macOS, Linux, Windows, web |
| Dart | [cipherbird_dart](https://pub.dev/packages/cipherbird_dart) | `dart pub add cipherbird_dart` | macOS, Linux, Windows, web |
| Node.js | [cipherbird](https://www.npmjs.com/package/cipherbird) | `npm install cipherbird` | macOS, Linux, Windows |
| Java and Kotlin | [cipherbird-jvm](https://central.sonatype.com/artifact/io.github.crdzbird/cipherbird-jvm) | `io.github.crdzbird:cipherbird-jvm` | macOS, Linux, Windows |
| Android and Wear OS | [cipherbird-android](https://central.sonatype.com/artifact/io.github.crdzbird/cipherbird-android) | `io.github.crdzbird:cipherbird-android` | Android 8.0 and later |
| Swift | [this repository](Sources/CipherBirdKit/README.md) | Swift Package Manager | iOS 15, macOS 12 and later, Apple silicon |
| .NET | [CipherBird](https://www.nuget.org/packages/CipherBird) | `dotnet add package CipherBird` | macOS, Linux, Windows |
| Go | [cipherbird](https://pkg.go.dev/github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird) | `go get github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird` | macOS, Linux, Windows |
| Python | [cipherbird](https://pypi.org/project/cipherbird/) | `pip install cipherbird` | macOS, Linux, Windows |
| Ruby | [cipherbird](https://rubygems.org/gems/cipherbird) | `gem install cipherbird` | macOS, Linux, Windows |
| Rust | [cipherbird](https://crates.io/crates/cipherbird) | `cargo add cipherbird` | macOS, Linux, Windows |

On the desktop the engines cover macOS on Apple silicon and Intel (Flutter and
Swift: Apple silicon only), Linux x64 and arm64 with glibc 2.35 or later, and
Windows x64.

The bindings do not all wrap the same amount. Flutter, Dart, Node.js and Go
wrap nearly everything below. Java, Kotlin, Android, Swift and .NET wrap the
core: hashes, encryption, signatures, key exchange and post-quantum. Python,
Ruby and Rust wrap what the recipes need. Each package README lists its own
surface.

---

## Capabilities

| Layer | What it does | Primitives |
|---|---|---|
| **Hash / KDF** | Hashes, password hashing, HKDF, HMAC | BLAKE2b, BLAKE3, SHA-256/512, HMAC-256/512, HKDF-256, Argon2id |
| **AEAD** | Authenticated encryption | XChaCha20-Poly1305, AES-256-GCM, SecretStream |
| **AEAD (hardened)** | Key/context **committing** AEAD (closes Invisible-Salamanders / partitioning-oracle), **nonce-misuse-resistant** AEAD | UtC CommittingAead (HKDF + XChaCha20-Poly1305), AES-256-GCM-SIV (RFC 8452) |
| **Asymmetric** | Key exchange, signing, sealed/hybrid boxes | X25519, Ed25519, Box, SealedBox, HybridBox |
| **Post-quantum** | NIST FIPS 203/204/205 | ML-KEM (512/768/1024), ML-DSA (44/65/87), SLH-DSA (128/192/256, SHA2 + SHAKE) |
| **Hybrid PQC** | Classical + post-quantum, secure if EITHER survives | X25519 + ML-KEM-768 (KEM), X-Wing, **X25519 + sntrup761** (NTRU-Prime KEM, a second lattice family), Ed25519 + ML-DSA-65 (signatures) |
| **Triple hybrid** | No single cryptanalytic point of failure across three families | **TripleHybridKem** (X25519 + ML-KEM-768 + sntrup761), **TripleSig** (Ed25519 + ML-DSA-65 + SLH-DSA, adds hash-based) |
| **Sealed messaging** | One-call authenticated PQ messaging, recipient-bound, streaming | **Flagship** (sntrup761 hybrid + hybrid sig), **Fortress** (triple KEM + triple sig), see below |
| **Secure channel** | Mutual auth + forward secrecy | Noise XX (`Noise_XX_25519_ChaChaPoly_SHA256`), vector-validated byte-exact vs `noise-c` |
| **Protocols** | Ratcheting sessions, public-key encryption, password login, threshold signing, verifiable randomness | Session and Session v2 (post-quantum ratchets), HPKE (RFC 9180), OPAQUE and OPRF (RFC 9497), FROST (RFC 9591), ECVRF (RFC 9381) |
| **BLS12-381** | Sign / verify / **aggregate** | via blst (aggregate + aggregate-verify) |
| **BBS anonymous credentials** | Multi-message signatures with **zero-knowledge selective disclosure**, **per-verifier pseudonyms**, and **blind issuance** | BBS (BLS12-381-SHA-256, CFRG drafts), sign/verify, ZK proof over a chosen subset, unlinkable-yet-per-context pseudonyms, issuer-blind committed attributes, see below |
| **P-256 (ES256)** | ECDSA with SHA-256 for JWS, Apple push and WebCrypto peers | raw `r || s` signatures, RFC 6979 nonces, strict PKCS#8 import (DER and PEM), over OpenSSL libcrypto; see `docs/P256.md` |
| **EVM / Bitcoin** | Blockchain interop primitives | Keccak-256 (original padding), RIPEMD-160, secp256k1 ECDSA (keygen / pubkey / sign / verify / **ecrecover**, RFC6979 + low-S) via libsecp256k1 |
| **High-level** | Vault (KDF to integrity to AEAD to signature), **MolecularVault** (cascade + Argon2id + committing, PQ-composable), Keyring (envelope encryption with device + passphrase slots, rotation, anti-downgrade), Shamir M-of-N secret sharing |  |
| **Compression** | Bounded zstd decompression for data compressed before it was encrypted (cipherpack chunks), on platforms with no zstd decoder of their own; not cryptography | zstd 1.6.0 decoder (RFC 8878) with an explicit output maximum, one-frame and content-size policies and distinct refusal codes; `cipherbird_zstd_decompress` |
| **True random bytes** | Random bytes made from physical noise measured during the call, for keys and seeds | `crypto::entropy::TrueRandom`: processor timing noise and the RDSEED hardware generator, SP 800-90B health tests, a Toeplitz extractor (uniform by the leftover hash lemma if the entropy credit holds), the system generator mixed into every block; one call in every binding; see `docs/TRUE_RANDOM.md` |
| **Defense-in-depth** | Steganography (DCT/QIM, phase coding) and LavaRand-style media entropy, framed as novelty / defense-in-depth, not as confidentiality primitives | PPM / BMP / PNG / GIF / JPEG / WAV / FLAC / MP3 / MP4 / AVI / CRVF |

- **Tokens.** PASETO v4.local, byte for byte the specification, and cb1, CipherBird's own tokens on BLAKE3 and the Ed25519 + ML-DSA-65 hybrid signature (`docs/CB1_TOKEN.md`), in C++, Go, Node and both Dart packages. One API reaches every format by its name (`v4.local`, `cb1.local`, `cb1.public`): list the formats, generate keys, issue, accept and peek, with the caller always naming the format it expects, so a new format is an engine change and nothing in the bindings (`docs/TOKEN_API.md`).

### Vault: per-message Argon2id, on or off

The Vault runs Argon2id on every seal and every open. That is what makes a
guessed master key expensive to test, and it is also the vault's main cost on
the device:

| Preset | Per seal and per open | Use it for |
|---|---|---|
| `interactive` (default) | Argon2id, 64 MiB, about 0.07 s on an Apple M3 Max | keys derived from something guessable |
| `sensitive` | Argon2id, 1 GiB, about 1.8 s on an Apple M3 Max | data at rest behind a guessable key |
| `withoutArgon2` | keyed BLAKE2b, under a microsecond, no extra memory | a master key that is already a random key of at least 32 bytes |

Phones are several times slower than these figures, and every call pays the
cost again. Turning Argon2id off is safe only for a random master key (a
device key, a keyring unlock, a KEM shared secret): it adds no work for an
attacker guessing a password, so the vault refuses it for keys under 32 bytes
and keyring passphrase slots refuse it outright. A packet opens only with the
preset it was sealed with. The C ABI names the presets
`CIPHERBIRD_KDF_INTERACTIVE`, `CIPHERBIRD_KDF_SENSITIVE` and
`CIPHERBIRD_KDF_WITHOUT_ARGON2`; Go has `KdfWithoutArgon2`, Dart
`KdfPreset.withoutArgon2`, Node `KdfPreset.WithoutArgon2`.

### MolecularVault, maximum-assurance layered encryption

Composition of vetted primitives (no new cryptography) that raises the
*practical* cost of decryption to this library's theoretical maximum:

```
plaintext -> XChaCha20-Poly1305 -> AES-256-GCM-SIV -> CommittingAead(UtC) -> "MVLT" envelope
   key = Argon2id(passphrase, tunable to GiBs)  |  a 32-byte full-entropy master
```

Defends against password guessing (memory-hard Argon2id), a single-cipher break
(two independent AEAD families with independent HKDF-split keys), key/context
confusion (key-committing outer layer), and tampering (authenticated, fails
closed). Its raw-key mode composes with the hybrid X25519+ML-KEM-768 KEM for
post-quantum (harvest-now-decrypt-later) defense.

### Flagship & Fortress, state-of-the-art sealed messaging

Two assurance tiers of one construction, **encapsulate to sign-then-encrypt
inside a key-committing cascade, recipient-bound, auth-first**, exposed as a
one-call, self-usable messaging layer in C++, Flutter, Dart, Node.js and Go (an `Identity` bundles a
party's recipient-KEM + sender-signature keypairs).

| | KEM (confidentiality) | Signature (authenticity) |
|---|---|---|
| **Flagship** (default) | X25519 + sntrup761 | Ed25519 + ML-DSA-65 |
| **Fortress** (max assurance) | + ML-KEM-768 (triple) | + SLH-DSA (triple) |

Every message is hybrid-PQ confidential (secure while *any* KEM leg holds),
hybrid-PQ authentic (forgery needs breaking *all* signature legs), key-committing,
and **recipient-bound**, a decrypting recipient can't re-forward it as if you'd
sent it to someone else. The surface: creating (`Identity`), one-shot
`seal`/`open`, `StreamSealer`/`StreamOpener` for large data (per-chunk integrity
now, sender-authenticity at finalize), `inspect`/`addressedTo` for keyless
routing. Swift reaches it through the C ABI. Try it: `make sealed`
(Node/Go/Dart/Swift).

Composition only, no new cryptography. Library-native wire format (not a
standard); static-recipient KEM, so not forward-secret against recipient-key
compromise (layer a ratchet for live FS).

### BBS, anonymous credentials & selective disclosure

A faithful, byte-exact implementation of the CFRG BBS drafts over BLS12-381-SHA-256
(via blst), for privacy-preserving credentials, a holder proves a signed
attribute set while revealing only what a verifier needs.

| Capability | What it enables | Standard |
|---|---|---|
| **Sign / verify** | One signature over a vector of messages (attributes) | `draft-irtf-cfrg-bbs-signatures` |
| **Selective disclosure** | A zero-knowledge proof that reveals a chosen subset of attributes while proving a valid signature covers *all* of them, the core of W3C Verifiable Credentials | same |
| **Per-verifier pseudonyms** | A holder is **unlinkable across verifiers** yet presents a **stable pseudonym per context**, a verifier recognises the same holder on return visits without any cross-verifier tracking | `draft-irtf-cfrg-bbs-per-verifier-linkability-02` |
| **Blind issuance** | The holder commits to private attributes the **issuer never sees**; the issuer blind-signs over the commitment plus its own attributes | `draft-irtf-cfrg-bbs-blind-signatures-02` |
| **Canonical-scalar helper** | `hash_to_scalar(member_secret, dst)` to a stable, deterministic per-holder pseudonym seed; `random_scalar()` for fresh secrets, both guaranteed `< r` so they never silently break a proof | base draft section D.2.3 vector |

Validated **byte-exact against the drafts' official test vectors** (generators,
commitment, blind-sign, proof, and `hash_to_scalar`); the pseudonym prover-secret
paths, where the vectors withhold the secret, are round-trip validated against the
byte-exact verifier. Available in **C++, Go, Dart, Flutter and Node.js**, and in
Swift through the C ABI. Composition/standards implementation only, no new cryptography.

```
Issuer                                   Holder                          Verifier
  |                                         |                                |
  |  <--- commitment (blinds secret attrs)  |                                |
  |                                         |                                |
  |  blind-sign(commitment + issuer attrs)  |                                |
  |  -------------------------------------> |  proof: reveal subset + nym    |
  |                                         |  ----------------------------> |
  |                                         |       verify(proof, pseudonym) |
```

---

## How it works

One C++ core is exposed through a stable C ABI; every language
binding is a thin wrapper over the **same** `libcipherbird_c`. There is no
per-language wire format, only the library's format, so ciphertext, packets,
signatures and MolecularVault "MVLT" envelopes are byte-identical across
languages.

```mermaid
flowchart TB
  subgraph core["C++20 core, include/cipherbird/*.hpp"]
    prim["Primitives<br/>AEAD, Ed25519/X25519, ML-KEM/ML-DSA/SLH-DSA<br/>BLS12-381, secp256k1, Keccak/RIPEMD/BLAKE3"]
    hl["Constructions<br/>Vault, MolecularVault, Flagship/Fortress sealed messaging<br/>Keyring, Noise XX, Shamir, media entropy"]
    safe["Result monad, SecureBuffer (mlock + zeroize), constant-time"]
  end
  core --> abi["C ABI, bridge/cipherbird_c.h / .cpp<br/>libcipherbird_c, 391 functions, exception-isolated"]
  abi --> ffi{{"FFI boundary (caller's concern)"}}
  ffi --> go["Go<br/>(cgo)"]
  ffi --> dart["Dart /<br/>Flutter"]
  ffi --> node["Node, Next.js<br/>, React (koffi)"]
  ffi --> jvm["Java /<br/>Kotlin (FFM)"]
  ffi --> android["Android /<br/>Wear OS (JNI)"]
  ffi --> swift["Swift<br/>(SPM)"]
  ffi --> net[".NET<br/>(P/Invoke)"]
```

**Data flow, a MolecularVault seal** (composition of vetted primitives, each
layer authenticating, keyed independently):

```mermaid
flowchart LR
  pw["passphrase"] --> ar["Argon2id<br/>memory-hard, GiB-tunable"]
  ar --> mk["master key (32B)"]
  mk --> hk["HKDF-SHA256<br/>domain-separated split"]
  hk --> k1["k1"]
  hk --> k2["k2"]
  pt["plaintext"] --> l1["XChaCha20-Poly1305<br/>k1"]
  k1 --> l1
  l1 --> l2["AES-256-GCM-SIV<br/>k2"]
  k2 --> l2
  l2 --> l3["CommittingAead / UtC<br/>keyed by master"]
  mk --> l3
  l3 --> env["'MVLT' envelope<br/>salt, params, ciphertext"]
```

> Swap `passphrase to Argon2id` for a **hybrid X25519+ML-KEM-768** shared secret
> and the same cascade becomes post-quantum. See the [recipes](#recipes-composition-in-practice).

---

## Recipes, composition in practice

The primitives compose. These **runnable** examples snap them together into
real-world flows, no new cryptography, just vetted parts wired up. The same
recipes are mirrored across five languages:

```sh
make recipes          # C++  (6 recipes, incl. Shamir threshold)
make go-recipes       # Go   (5)
make node-recipes     # Node (5)
make swift-recipes    # Swift (5)
make flutter-recipes  # Flutter/Dart (5, via flutter test)
```

| Recipe | Composition | Demonstrates |
|---|---|---|
| **File-as-key vault** | media entropy (deterministic) to master to MolecularVault | "your file is your key", reproducible, nothing stored |
| **Post-quantum message** | hybrid X25519+ML-KEM-768 to shared secret to MolecularVault | harvest-now-decrypt-later resistance |
| **Sign-then-seal** | Ed25519+ML-DSA signature carried inside a MolecularVault | authenticity + confidentiality in one envelope |
| **Threshold vault** | MolecularVault key split 3-of-5 via Shamir | no single custodian can open, or block, the secret |
| **EVM wallet** | secp256k1 to Keccak-256 address to sign to ecrecover | Ethereum-style signing, end to end |
| **Keyring-guarded vault** | Keyring (device + passphrase) to MolecularVault master | master key never at rest in plaintext; slots revocable |
| **Sealed messaging** (`make sealed`) | Flagship / Fortress: hybrid KEM to sign-then-encrypt in a committing cascade, recipient-bound, streaming | one-call authenticated PQ messaging with an `Identity`, both tiers, Node/Go/Dart/Swift |

Source: [`example/recipes.cpp`](example/recipes.cpp) ,
[Go](bridge/bindings/go/recipes/main.go) ,
[Node](bridge/bindings/cipherbird-node/recipes.js),
[Swift](bridge/bindings/swift/cli/recipes.swift) ,
[Flutter](bridge/bindings/cipherbird/test/recipes_test.dart).
The same envelopes open across languages, a value sealed by the Go recipe opens
in the Swift recipe and vice-versa, because every binding wraps the same core.

### Security profiles & composable recipes

Every binding except Android also ships a **`SecurityProfile`** (`balanced` / `high` /
`maximum`, every algorithm parameter moves together) and a **`Recipe`**: a
composable pipeline *key source to AEAD cascade to optional signature to optional
FEC to optional stego carrier*. The envelope is one byte-identical wire format
in Dart, Go, Node, Swift, Java/Kotlin, Python, Ruby, Rust and .NET
(`make recipe-interop` proves 72 pairs, each language opening what every other one sealed).

```dart
final r = CipherBirdRecipe.maximumSecurity(lib)
    .withPassphrase('correct horse battery staple')
    .signedBy(id.secretKey, algorithm: SignatureAlgorithm.hybrid)
    .verifiedBy(id.publicKey);
final back = r.open(r.seal(secret));
```

**Every part is replaceable.** Three extension points exist in each of those bindings,
with the library's own implementations built on the same bases, so a custom
part is a first-class citizen:

| Extension point | Built-ins | Plug in your own |
|---|---|---|
| `ProtectionLayer`, one AEAD layer in the cascade | XChaCha20-Poly1305, AES-256-GCM, key-committing, MolecularVault | subclass, then `ProtectionLayer.register()`; to **mix several ciphers as one layer**, extend `CascadeLayer` |
| `KeySource`, where the 32-byte root key comes from | raw key, passphrase (Argon2id), media file | a hardware token, a KMS, a keyring unlock, `withKeySource()` |
| `SignatureScheme`, how the plaintext is signed | Ed25519, Ed25519+ML-DSA-65 hybrid | another algorithm, `signedWith()` / `verifiedWith()` |

```dart
class BeltAndBraces extends CascadeLayer {
  const BeltAndBraces() : super(id: 201, wireName: 'belt-and-braces',
      layers: [ProtectionLayer.xchacha20Poly1305, ProtectionLayer.aes256Gcm, MyLayer()]);
}
ProtectionLayer.register(const BeltAndBraces());
final env = CipherBirdRecipe(lib).withKey(key).withLayers([const BeltAndBraces()]).seal(secret);
```

What the recipe keeps for itself, whatever you plug in: a layer never chooses
its key (fresh 32-byte HKDF sub-key per layer per envelope, bound to the salt
and the layer's wire name); no layer can opt out of the authenticated header;
the order sign to encrypt to correct to conceal is fixed; a key source must return
exactly 32 bytes; ids 0 to 127 are reserved and enforced, so a custom part can
never shadow a built-in. A custom part opens only where the same id + wire name
+ algorithm is registered, and because the wire name feeds the key derivation,
a mismatched implementation fails the AEAD tag rather than yielding garbage.

Verify per language: `make {node,swift,java,kotlin,python,ruby,rust,dotnet,dart}-security`;
Go covers it in `go test ./cipherbird`.

---

## Performance

[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) compares the engine and its
bindings with the libraries each ecosystem already uses, in single operations
and in whole workflows. One row of it, a post-quantum message of 1 KiB
(encapsulate, encrypt, sign, verify, decapsulate, decrypt) on an Apple M3 Max:

| Language | CipherBird | Fastest other library | Result |
|---|---|---|---|
| Java | 173.75 us | 318.19 us (Bouncy Castle) | 1.8x faster |
| Swift | 156.35 us | 272.61 us (CryptoKit) | 1.7x faster |
| Go | 153.34 us | 217.97 us (standard library and x/crypto) | 1.4x faster |
| Node.js | 177.49 us | 256.31 us (node:crypto) | 1.4x faster |
| C++ | 172.93 us | 202.48 us (libsodium) | about the same |
| Rust | 154.04 us | 96.41 us (aws-lc-rs) | 1.6x slower |

It is not the fastest everywhere. An encrypted 16 MiB backup is 1.7x slower
than OpenSSL in C++, and thousands of tiny hash calls are slower than the
built-in libraries of Go, Java and Node.js, because each call crosses into
the engine. The machine was in use during the run, so read the ratios and not
the absolute times.

---

## Production posture

| Discipline | Status |
|---|---|
| Test suite | **683 / 683 passing** in CI on macOS arm64 (custom zero-dependency runner) |
| Memory safety | **AddressSanitizer + UBSan clean**, all suites |
| Concurrency | **ThreadSanitizer clean** (multithreaded stress test); every call that reaches OpenSSL is tested cold from many threads under signals and at thread exit, after the macOS lock-wait hang fixed in 1.5.0 (`docs/P256.md`, "Threads") |
| Differential fuzzing | libFuzzer harness in CI; wrapper versus raw libsodium byte-equality; a scheduled 30-minute campaign over the media parsers, each finding fixed with a regression test (1.6.0 fixed a JPEG Huffman table overrun it found) |
| Constant-time | `ctgrind`/Valgrind probe over `secure_equal`, AEAD, KEM decaps, keyring unlock (`-DCIPHERBIRD_CT_VALGRIND=ON`); the Linux `ctgrind` CI job blocks on any secret-dependent branch |
| Known-answer tests | RFC/FIPS vectors for the underlying primitives; **byte-exact KAT for Noise XX vs the official `noise-c` vector** |
| Secrets in memory | `SecureBuffer` with `sodium_mlock`/`sodium_munlock`; zeroization audited (see threat model section 8) |
| C-ABI boundary | Exception isolation, indistinguishable error returns (no oracle), bounds-checked length math |
| Language coverage | every published package is tested by running it, in CI or in the Engines workflow, not only by compiling it |
| Self-contained binary | the macOS engine depends only on libraries that ship with macOS; every third-party library is linked in |
| Release pipeline | every shipped engine is built in CI from hash-pinned sources (`.github/workflows/engines.yml`) with build provenance attestations; `release.yml` runs on `v*` tags only after CI is green for that commit, verifies the attestation of every committed binary, and attaches the binaries, SBOM, checksums and signature to the release |

The full threat model, assets, AI-assisted adversary, security arguments for
the original compositions (Vault, Keyring, hybrid KEM combiner, committing
AEAD), zeroization audit, lives in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

**Build profiles.** `-DCIPHERBIRD_PROFILE=full` (default) builds everything.
`core` is `full` without steganography and media entropy, 10 to 16 percent
smaller (3.4 MB instead of 4.0 MB on Android arm64, 2.8 MB instead of
3.1 MB on iOS, 2.4 MB instead of 2.9 MB of WebAssembly). It still exports every function of the header, so each
binding loads it unchanged. The functions it leaves out fail with "not
available in the core profile", and so does Suite's file-as-key mode. Every
release attaches the core engines next to the full ones (`*-core-*` assets,
attested by the same Engines run). On the platform scripts, set
`CIPHERBIRD_PROFILE=core`. `bank` drops steganography, media entropy and the library-native combiners
and makes X-Wing, HPKE with ML-KEM and the v2 envelopes (Suite v2, Session
v2) the defaults; it is the audit target in [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md).
`fips` compiles only operations the OpenSSL FIPS Provider (CMVP #5586,
OpenSSL 3.5.9) performs in approved mode and references no libsodium
primitive; see the `bank_profile` and `fips_profile` CI jobs.

**Validated modules on devices.** `package:cipherbird/cipherbird_fips.dart`
(`DeviceFips`) performs the approved operations (SHA-2, HMAC, HKDF, PBKDF2,
DRBG, AES-256-GCM, P-256) inside the module the platform already validated:
Apple corecrypto behind CryptoKit on iOS and macOS, the Android platform
providers on Android, and the OpenSSL FIPS Provider when the engine is the
fips profile. The web build is approved for ephemeral data only and
`CipherBird.requireApprovedFor` enforces it.

**Pending before regulated production:** the external audit scoped in
`docs/AUDIT_SCOPE.md` has to be performed by an independent reviewer; every
control that repository can hold (signed commits and tags, code-owner
review, blocking constant-time job, validated-module routing) is in place.
The primitives themselves come from vetted upstreams.

> **Standard warranty disclaimer applies.** The software is provided **as is**,
> without warranty of any kind. Cryptography is high-stakes; deployments are
> the operator's responsibility. See the LICENSE for the full disclaimer.

---

## License, MIT

This project is licensed under the [MIT License](LICENSE).

You're free to **use, modify, distribute, and build commercial products on top
of it**. The only requirement is to **preserve the copyright notice** and
credit the author. That's it.

The standard MIT warranty disclaimer applies, provided "as is", no warranty.
Cryptography is high-stakes; deployments are the operator's responsibility.

---

## Multi-language usage, step by step

The C++ library is exposed through a single C ABI (`bridge/cipherbird_c.h`),
and each package below brings the engine with it. Add the dependency and call
the API.

Most examples **round-trip the post-quantum hybrid KEM** (X25519 +
ML-KEM-768): one side makes a key pair, the other encapsulates, and both end
with the same shared secret.

### Flutter and Dart (cipherbird)

Two pub.dev packages share one source tree and one API: `cipherbird` for
Flutter apps, and `cipherbird_dart` for servers, command-line tools, desktop
programs and browser apps without Flutter.

1. **Add the package.** `flutter pub add cipherbird`, or
   `dart pub add cipherbird_dart`.
2. **Get the engine, if needed.** Flutter needs no step. `cipherbird_dart`
   carries the engines for Apple silicon and the web; on Linux, Windows and
   Intel Macs run `dart run cipherbird_dart:install_engine` once, which
   downloads the engine and checks its SHA-256.
3. **Import and call.**
   ```dart
   import 'package:cipherbird/cipherbird.dart';

   Future<void> main() async {
     await CipherBird.preload();
     final lib = CipherBird.load();
     final kp = lib.hybridKemKeygen();
     final (ciphertext, secret) = lib.hybridKemEncapsulate(kp.publicKey);
     final same = lib.hybridKemDecapsulate(ciphertext, kp.secretKey);
     assert(secret.length == same.length);
   }
   ```
   `preload` returns at once on native platforms and waits for the
   WebAssembly engine in the browser.
4. **On the web,** run `dart run cipherbird:web_setup` once from the app root.
   It adds the engine script to `web/index.html` with its integrity digest.

The full guides are the READMEs of
[cipherbird](bridge/bindings/cipherbird/README.md) and
[cipherbird_dart](bridge/bindings/cipherbird_dart/README.md).

### Node.js (npm)

1. **Install.** `npm install cipherbird`. The package carries the engines for
   macOS (Apple silicon and Intel), Linux x64 and arm64, and Windows x64; on
   another platform build the library from this repository and point
   `CIPHERBIRD_LIBRARY` at it. From source:
   `cd bridge/bindings/cipherbird-node && npm install`.
2. **Use.** The loader resolves the bundled binary from
   `prebuilds/<platform>-<arch>/` automatically; the surface is the same as
   the Dart packages, flat and grouped by domain.
   ```js
   const cipherbird = require('cipherbird');
   console.log('engine:', cipherbird.version());
   const kp = cipherbird.pq.xwing.keygen();
   const { ciphertext, sharedSecret } = cipherbird.pq.xwing.encapsulate(kp.publicKey);
   const ssDec = cipherbird.pq.xwing.decapsulate(ciphertext, kp.secretKey);
   console.log('match:', sharedSecret.equals(ssDec), 'ss bytes:', sharedSecret.length);
   const key = cipherbird.SymmetricKey.generate();
   console.log(key.decryptText(key.encryptText('meet at dawn')));
   ```
3. **Run.** `node your_script.js`. No `LD_LIBRARY_PATH`, no `--dlopen`.

### JVM (Java / Kotlin)

JDK 22 or later (the binding uses the Foreign Function and Memory API). The
jar packs the engines for macOS (Apple silicon and Intel), Linux x64 and
arm64, and Windows x64 under `native/`, and extracts the one for the machine at startup;
`CIPHERBIRD_LIBRARY` points at another build instead.

1. **Add the dependency** from Maven Central:
   ```kotlin
   implementation("io.github.crdzbird:cipherbird-jvm:2.0.3")
   ```
2. **Call it:**
   ```java
   try (var c = new cipherbird.CipherBird()) {
       c.init();
       System.out.println(c.version());
       var kp  = c.hybridKemKeygen();
       var enc = c.hybridKemEncapsulate(kp.publicKey());
       byte[] dec = c.hybridKemDecapsulate(enc.ciphertext(), kp.secretKey());
       assert java.util.Arrays.equals(enc.sharedSecret(), dec);
   }
   ```
3. **Run** with `--enable-native-access=ALL-UNNAMED`, which lets the binding
   call the engine without a warning. The full guide is
   [bridge/bindings/cipherbird-jvm/README.md](bridge/bindings/cipherbird-jvm/README.md).

### Android and Wear OS (Kotlin, JNI)

For plain Kotlin apps (Compose or Views) on Android 8.0 (API 26) and later,
Wear OS included. An AAR carries the engine and a small JNI glue library for
arm64-v8a, armeabi-v7a and x86_64; the API mirrors the JVM binding's names.

1. **Add the dependency** from Maven Central:
   ```kotlin
   implementation("io.github.crdzbird:cipherbird-android:2.0.3")
   ```
2. **Call it:**
   ```kotlin
   val cb = cipherbird.CipherBird()
   val kp = cb.hybridKemKeygen()
   val enc = cb.hybridKemEncapsulate(kp.publicKey)
   check(cb.hybridKemDecapsulate(enc.ciphertext, kp.secretKey).contentEquals(enc.sharedSecret))
   ```
   See [bridge/bindings/cipherbird-android/README.md](bridge/bindings/cipherbird-android/README.md).

### Swift (Swift Package Manager)

The repository root is a Swift package. Its product, `CipherBird`, gives the
`CipherBirdKit` Swift API over the attested `CipherBird.xcframework.zip` of
the release that names the version (iOS 15+ device and Apple-silicon
simulator, macOS 12+ arm64), checked by SwiftPM against the SHA-256 in
`Package.swift`.

1. **Add the package.** In your app's `Package.swift`:
   ```swift
   dependencies: [
     .package(url: "https://github.com/Crdzbird/CipherBird", from: "2.0.0"),
   ],
   targets: [
     .target(name: "YourApp", dependencies: [
       .product(name: "CipherBird", package: "CipherBird"),
     ]),
   ]
   ```
   In Xcode: File, Add Package Dependencies, and the same URL.
2. **Use.** Functions take and return `Data`, throw `CipherBirdError` with
   the engine's status and message, and secrets come back as `SecretBytes`,
   which zeroes itself when released.
   ```swift
   import CipherBirdKit
   let key = try CipherBird.symKeygen()
   let sealed = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
   ```
   `CipherBirdKit` also re-exports the C ABI of `cipherbird_c.h` for the
   families it does not wrap yet. The guide, with the platform table,
   recipes, errors and thread safety, is
   [Sources/CipherBirdKit/README.md](Sources/CipherBirdKit/README.md).

`bridge/bindings/swift` holds a macOS SwiftUI demo over a locally built
`CipherBird.xcframework` (`./scripts/ios/build_all.sh`), which can also add
watchOS slices.

### .NET (NuGet)

1. **Add the package:** `dotnet add package CipherBird`. It targets .NET 8 and
   later.
2. **Use.** The package carries the engines for osx-arm64, osx-x64,
   linux-x64, linux-arm64 and win-x64 under `runtimes/<rid>/native/`, and the runtime
   loads the one for the machine.
   ```csharp
   using CipherBirdNet;
   CipherBird.Init();
   Console.WriteLine(CipherBird.Version());
   var (pub, sec) = CipherBird.HybridKemKeygen();
   var (ct, ss)   = CipherBird.HybridKemEncapsulate(pub);
   var ssDec      = CipherBird.HybridKemDecapsulate(ct, sec);
   ```
3. **Run.** `dotnet run -c Release`. The full guide is
   [bridge/bindings/cipherbird-dotnet/CipherBird/README.md](bridge/bindings/cipherbird-dotnet/CipherBird/README.md).

### Go (cgo)

The module ships the engine as a static archive per platform, so Go
1.24 and a C compiler are all it needs. Platforms and build tags are in the
[Go README](bridge/bindings/go/README.md).

1. **Install:**
   ```bash
   go get github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird
   ```
2. **Run the showcase from a checkout:**
   ```bash
   cd bridge/bindings/go
   go run ./showcase
   ```
3. **Use from your code:**
   ```go
   package main

   import (
       "bytes"
       "fmt"

       "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
   )

   func main() {
       if err := cipherbird.Init(); err != nil { panic(err) }
       kp := cipherbird.HybridKemKeygen()
       enc, _ := cipherbird.HybridKemEncapsulate(kp.Public)
       dec, _ := cipherbird.HybridKemDecapsulate(enc.Ciphertext, kp.Secret)
       fmt.Println(bytes.Equal(enc.SharedSecret, dec))
   }
   ```

### Python, Ruby and Rust

These bindings wrap the recipes and the primitives they are built from. Each
package carries its engine, so there is nothing to build or configure:

```bash
pip install cipherbird
```

```bash
gem install cipherbird
```

```bash
cargo add cipherbird
```

A quick start and the full list of functions are in each README:
[Python](bridge/bindings/cipherbird-python/README.md),
[Ruby](bridge/bindings/cipherbird-ruby/README.md),
[Rust](bridge/bindings/cipherbird-rust/README.md).

---

## Building from source (C++ + C ABI)

```bash
# Native dependencies (macOS)
brew install cmake ninja libsodium liboqs blake3 openssl@3 secp256k1
bash scripts/ci/install_blst.sh /opt/homebrew

# Build + run the C++ test suite (683 cases, ASan and UBSan clean)
cmake -S . -B build/test -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCIPHERBIRD_BUILD_TESTS=ON -DCIPHERBIRD_BUILD_BRIDGE=OFF
cmake --build build/test --target cipherbird_tests
./build/test/cipherbird_tests

# Showcases: cipherbird_showcase walks every feature in the full profile,
# cipherbird_showcase_bank the standards-track surface (full and bank profiles),
# cipherbird_showcase_fips the OpenSSL FIPS Provider layer (fips profile).
# The Flutter showcase lives in bridge/bindings/cipherbird/example (one screen
# per capability, runs on iOS, Android, macOS and the web).
cmake --build build/test --target cipherbird_showcase cipherbird_showcase_bank
./build/test/cipherbird_showcase && ./build/test/cipherbird_showcase_bank

# Build the shared C library used by every binding
cmake -S . -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/release --target cipherbird_c

# Sealed, self-contained static archive: every dependency linked in, with a
# no-sock/no-dso libcrypto so the binary carries no socket or dlopen code.
bash scripts/build_static_archive.sh          # writes build/static/libcipherbird_c.a
make audit                                     # no-ambient-authority symbol gate

# Optionally back ML-KEM/ML-DSA/SLH-DSA with OpenSSL EVP (FIPS-track) vs liboqs
cmake -S . -B build/ossl -G Ninja -DCIPHERBIRD_PQ_BACKEND_OPENSSL=ON   # see pq.hpp
```

The C++ core is header-only except for the steganography codecs (stb_image,
stb_image_write and dr_flac), which compile once, in `src/codecs.cpp`. The
CMake target `crypto::cipherbird` adds that file to every target that links
it; a build without CMake compiles `src/codecs.cpp` in the full profile.

The engine has its own version, 4.1.0 today, apart from the package versions.
It is set in one place, `CIPHERBIRD_VERSION_MAJOR`, `MINOR`
and `PATCH` in `bridge/cipherbird_c.h`. At run time `cipherbird_version()`,
`cipherbird_abi_version()` and `cipherbird_features()` say which engine a
binding loaded and which families it was built with.

See [`PUBLISHING.md`](PUBLISHING.md) for how each package is built and
published, the supply-chain pipeline (cosign / SBOM / SLSA), and
the publish checklist.

---

## Documentation

- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), adversary model, security
  arguments for original constructions, zeroization audit, assurance posture
- [`docs/SELF_CONTAINMENT.md`](docs/SELF_CONTAINMENT.md), no-ambient-authority
  audit, sealed (no-sock/no-dso) static build, dependency-substitution defense
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md), speed and features against other
  libraries, per language
- [`docs/ABI_V4.md`](docs/ABI_V4.md), what changed in version 4 of the C ABI
- [`docs/TOKEN_API.md`](docs/TOKEN_API.md) and
  [`docs/CB1_TOKEN.md`](docs/CB1_TOKEN.md), the token API and the cb1 format
- [`docs/P256.md`](docs/P256.md), ES256 signatures, keys and threads
- [`docs/TRUE_RANDOM.md`](docs/TRUE_RANDOM.md), random bytes from measured physical noise
- [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md), the scope for an external audit
- [`docs/ROADMAP.md`](docs/ROADMAP.md), candidate primitives for later iterations
- [`PUBLISHING.md`](PUBLISHING.md), per-ecosystem packaging + release pipeline
- `bridge/cipherbird_c.h`, the C ABI surface every binding marshals over

---

## Contributing

Issues and pull requests welcome. **Do not file vulnerabilities as public
issues**: use the private reporting route and response targets in
[SECURITY.md](SECURITY.md). Before submitting code, please ensure
the test suite still runs clean (`./build/test/cipherbird_tests`) and that
`scripts/verify_bindings.sh` stays green.
