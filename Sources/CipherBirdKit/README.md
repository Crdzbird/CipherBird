# CipherBirdKit

CipherBirdKit is the Swift interface to the CipherBird cryptography engine:
hashes, password hashing, authenticated encryption, classical and
post-quantum signatures and key exchange, BLS, streaming encryption and
composable protection recipes. Every call takes and returns `Data`, throws a
`CipherBirdError` that carries the engine's status code, and returns secret
keys as `SecretBytes`, which zero themselves when released.

- [Install](#install)
- [Platforms](#platforms)
- [Quick start](#quick-start)
- [Recipes](#recipes)
- [Errors](#errors)
- [Threads](#threads)
- [Secrets](#secrets)
- [What is not wrapped](#what-is-not-wrapped)
- [Developing the package](#developing-the-package)

## Install

The package is the CipherBird repository itself. In `Package.swift`:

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

In Xcode: File, Add Package Dependencies, the same URL, and add the
`CipherBird` product to your target.

Then:

```swift
import CipherBirdKit
```

### Why the product is `CipherBird` and the module is `CipherBirdKit`

The package ships the engine as a prebuilt `CipherBird.xcframework`, and the
framework's own module, the C ABI of `cipherbird_c.h`, is named `CipherBird`.
A Swift module cannot have the same name as a module it imports, so the Swift
layer is `CipherBirdKit`. The product carries the project's name,
`CipherBird`, and brings the Swift layer, which links the framework for you.
`import CipherBirdKit` re-exports the C module, so the one import gives the
Swift API and, for anything the Swift API does not cover, every
`cipherbird_*` C function.

## Platforms

| Platform | Architectures | Minimum | Engine |
|---|---|---|---|
| iOS device | arm64 | iOS 15 | bundled |
| iOS simulator | arm64 (Apple silicon Macs) | iOS 15 | bundled |
| macOS | arm64 | macOS 12 | bundled |
| macOS on Intel, iOS simulator on Intel Macs | x86_64 | | not bundled |
| watchOS | arm64, arm64_32 | watchOS 10 | not bundled; build the slices with `scripts/ios/build_all.sh iphoneos iphonesimulator macosx watchos watchsimulator` and point `CIPHERBIRD_XCFRAMEWORK` at the result (see below) |
| tvOS, visionOS, Mac Catalyst, Linux | | | not available |

The engine is the attested `CipherBird.xcframework.zip` of the GitHub
release that matches the package version. SwiftPM downloads it and checks its
SHA-256 against the one in `Package.swift`. It is a dynamic framework; an app
target embeds it with no further steps. Engine 4.0.0, C ABI 4.

## Quick start

```swift
import CipherBirdKit
import Foundation

let digest = try CipherBird.sha256(Data("abc".utf8))

let key = try CipherBird.symKeygen()
let sealed = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
let opened = try CipherBird.xchacha20Decrypt(sealed, key: key)

let signer = try CipherBird.hybridSigKeygen()
let signature = try CipherBird.hybridSigSign(Data("release 2.0.0".utf8), secretKey: signer.secretKey)
let valid = try CipherBird.hybridSigVerify(Data("release 2.0.0".utf8), signature: signature, publicKey: signer.publicKey)

let bob = try CipherBird.hybridKemKeygen()
let sent = try CipherBird.hybridKemEncapsulate(publicKey: bob.publicKey)
let received = try CipherBird.hybridKemDecapsulate(ciphertext: sent.ciphertext, secretKey: bob.secretKey)
let agreed = try CipherBird.secureEqual(received, sent.sharedSecret)
```

A runnable version is `Sources/CipherBirdKitExample/main.swift`; from a
clone of the repository: `swift run CipherBirdKitExample` (until the 2.0.0
release exists, prefix it with the `CIPHERBIRD_XCFRAMEWORK` setting shown in
[Developing the package](#developing-the-package)).

Every function is a static member of `CipherBird`. Byte arguments accept any
`ContiguousBytes`: `Data`, `[UInt8]`, a slice, or a `SecretBytes`. The engine
starts on the first call; `try CipherBird.initialize()` starts it ahead of
time and reports a problem early.

## Recipes

### Hash, MAC and derive keys

```swift
let sha = try CipherBird.sha256(Data("abc".utf8))
let blake = try CipherBird.blake3(Data("abc".utf8), length: 64)

let macKey = try CipherBird.randomBytes(32)
let mac = try CipherBird.hmacSha256(Data("message".utf8), key: macKey)
let macValid = try CipherBird.hmacSha256Verify(Data("message".utf8), mac: mac, key: macKey)

let inputKeyMaterial = try CipherBird.randomBytes(32)
let sessionKey = try CipherBird.hkdfDerive(inputKeyMaterial, salt: Data(), info: Data("chat v1 send".utf8))
```

`sha512`, `blake2b` (optionally keyed), `blake3Keyed`, `blake3DeriveKey`,
`hmacSha512`, `hkdfExtract` and `hkdfExpand` follow the same shape.

### Encrypt and decrypt (AEAD)

```swift
let key = try CipherBird.symKeygen()
let header = Data("invoice 42".utf8)
let ciphertext = try CipherBird.xchacha20Encrypt(Data("pay 10 EUR".utf8), key: key, aad: header)
let plaintext = try CipherBird.xchacha20Decrypt(ciphertext, key: key, aad: header)
```

XChaCha20-Poly1305 picks a random 24-byte nonce for every message and puts
it in the output (`nonce || ciphertext || tag`, 40 bytes of overhead), so one
key can seal any number of messages. `aad` is authenticated but not
encrypted; decryption needs the same bytes. A wrong key, a wrong `aad` or a
changed byte throws with status `.verify`.

`aes256gcmEncrypt` and `aes256gcmDecrypt` have the same shape (28 bytes of
overhead; keep a key under about 2^32 messages), as do `committingEncrypt`
and `committingDecrypt`, a key-committing AEAD for keys derived from
passwords or shared between several recipients.

### Encrypt a large file in chunks

```swift
let streamKey = try CipherBird.symKeygen()
let writer = try SecretStreamEncryptor(key: streamKey)
let chunk1 = try writer.push(Data("first part, ".utf8))
let chunk2 = try writer.finish(Data("last part".utf8))

let reader = try SecretStreamDecryptor(key: streamKey, header: writer.header)
let part1 = try reader.pull(chunk1)
let part2 = try reader.pull(chunk2)
let complete = part2.isFinal
```

Store `writer.header` (24 bytes, not secret) and each chunk with its length.
A reader detects a chunk that was changed, reordered, dropped or repeated;
input that ends before a chunk with `isFinal` was cut short.

### Hash passwords with Argon2id

```swift
let phc = try CipherBird.argon2idHashStr("correct horse battery staple")
let matches = try CipherBird.argon2idVerifyStr("correct horse battery staple", phc: phc)

let salt = try CipherBird.randomBytes(16)
let fileKey = try CipherBird.argon2idDerive("correct horse battery staple", salt: salt)
```

`argon2idHashStr` returns a PHC string (`$argon2id$v=19$m=65536,t=2,p=1$...`)
that records the salt and the cost; store it and pass it to
`argon2idVerifyStr`. `argon2idDerive` turns a password into a key; store the
salt (and the cost) next to what the key encrypts.

The cost is what an attacker pays for every guess:

- `mem`: the memory each attempt fills, in bytes. Memory is what makes
  guessing on GPUs and custom hardware expensive. Default 64 MiB.
- `ops`: passes over that memory. Default 2.

The defaults take about 0.1 s on a recent Mac and several times longer on a
phone. Raise `mem` first, as far as your slowest supported device allows
within an acceptable delay, for example
`argon2idHashStr(password, ops: 3, mem: 256 * 1024 * 1024)`. Each overload
also accepts the password as bytes, which you can wipe afterwards.

### Sign and verify

```swift
let ed = try CipherBird.ed25519Keygen()
let edSignature = try CipherBird.ed25519Sign(Data("hello".utf8), secretKey: ed.secretKey)
let edValid = try CipherBird.ed25519Verify(Data("hello".utf8), signature: edSignature, publicKey: ed.publicKey)

let pq = try CipherBird.mlDsaKeygen(.level65)
let pqSignature = try CipherBird.mlDsaSign(Data("hello".utf8), secretKey: pq.secretKey, level: .level65)
let pqValid = try CipherBird.mlDsaVerify(Data("hello".utf8), signature: pqSignature, publicKey: pq.publicKey, level: .level65)
```

Verification answers `true` or `false`; it throws only for a malformed
argument, such as a key of the wrong size. `ed25519KeygenFromSeed`,
`slhDsaKeygen`, `slhDsaSign` and `slhDsaVerify` (hash-based, FIPS 205) and
the hybrid `hybridSigKeygen`, `hybridSigSign` and `hybridSigVerify`
(Ed25519 and ML-DSA-65; a forgery needs both broken) work the same way.

### Agree on a key

```swift
let alice = try CipherBird.x25519Keygen()
let bob = try CipherBird.x25519Keygen()
let aliceSide = try CipherBird.x25519SharedSecret(secretKey: alice.secretKey, publicKey: bob.publicKey)
let bobSide = try CipherBird.x25519SharedSecret(secretKey: bob.secretKey, publicKey: alice.publicKey)
let x25519Key = try CipherBird.hkdfDerive(aliceSide, info: Data("demo v1".utf8))
```

Never use a raw shared secret as a key; derive one with `hkdfDerive` per
purpose. `boxEncrypt` and `boxDecrypt` (sender to recipient) and
`sealedboxEncrypt` and `sealedboxDecrypt` (anonymous sender) wrap the same
exchange with encryption.

### Post-quantum and hybrid key exchange

```swift
let recipient = try CipherBird.hybridKemKeygen()
let encapsulation = try CipherBird.hybridKemEncapsulate(publicKey: recipient.publicKey)
let recovered = try CipherBird.hybridKemDecapsulate(ciphertext: encapsulation.ciphertext, secretKey: recipient.secretKey)
let messageKey = try CipherBird.hkdfDerive(recovered, info: Data("messages v1".utf8))

let kem = try CipherBird.mlKemKeygen(.level1024)
let toKem = try CipherBird.mlKemEncapsulate(publicKey: kem.publicKey, level: .level1024)
let fromKem = try CipherBird.mlKemDecapsulate(ciphertext: toKem.ciphertext, secretKey: kem.secretKey, level: .level1024)
```

The sender publishes nothing secret: it encapsulates to the recipient's
public key, sends `encapsulation.ciphertext`, and both sides hold the same
32-byte shared secret. The hybrid KEM (X25519 and ML-KEM-768) stays safe
while either half is unbroken; it is the recommended choice for data that
must stay secret for years. `sntrupX25519*` is a second hybrid on a
different lattice family, and `xwingKeygen`, `xwingEncapsulate` and
`xwingDecapsulate` implement X-Wing for interoperability with other
implementations.

### BLS aggregate signatures

```swift
let voters = try (0..<3).map { _ in try CipherBird.blsKeygen() }
let ballots = (0..<3).map { Data("ballot \($0)".utf8) }
let votes = try zip(ballots, voters).map { try CipherBird.blsSign($0, secretKey: $1.secretKey) }
let tally = try CipherBird.blsAggregate(votes)
let allValid = try CipherBird.blsAggregateVerify(messages: ballots, publicKeys: voters.map(\.publicKey), signature: tally)
```

### Protection recipes

A recipe stacks protections (a key source, a cascade of AEADs, an optional
signature, optional error correction) and writes one self-describing
envelope that every CipherBird binding opens: an envelope sealed here opens
in Dart, Node or Go, and the other way round.

```swift
let rootKey = try CipherBird.symKeygen()
let author = try CipherBird.ed25519Keygen()
let recipe = try CipherBird.recipe(.high)
    .withKey(rootKey)
    .signedBy(author.secretKey)
    .verifiedBy(author.publicKey)
let envelope = try recipe.seal(Data("the treaty text".utf8))
let treaty = try recipe.open(envelope)

let byPassphrase = CipherBird.maximumSecurity().withPassphrase("a long passphrase")
let locked = try byPassphrase.seal(Data("diary".utf8))
```

`SecurityProfile` (`.balanced`, `.high`, `.maximum`) sets every parameter at
once: the AEAD cascade, the Argon2id cost of a passphrase recipe and the
post-quantum levels it recommends. Each layer gets its own HKDF key, the
header is authenticated by every layer, and the order (sign, encrypt,
correct) is fixed. `withKeyFile` and `withKeyBytes` derive the key from a
photo or recording, `withFec` adds error correction, and
`sealIntoCarrier` and `openFromCarrier` hide the envelope in an image.
Custom parts adopt `ProtectionLayer`, `KeySource` or `SignatureScheme` with
an id from 128 to 255; subclass `CascadeLayer` to compose ciphers into one
layer, and `CipherBirdRecipe.register(layer:)` it on the opening side.

## Errors

Every failure throws `CipherBirdError`:

- `status`: a `CipherBirdStatus`, the C ABI v4 `CryptoStatus`.
- `statusName`: its C name, such as `CIPHERBIRD_E_VERIFY`.
- `message`: the engine's `cipherbird_last_error()` text, read on the same
  thread right after the call; for people and logs, never secret, and not
  stable across versions.

Branch on `status`, never on `message`:

```swift
let key = try CipherBird.symKeygen()
var tampered = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
tampered[tampered.count - 1] ^= 1
do {
    _ = try CipherBird.xchacha20Decrypt(tampered, key: key)
} catch let error as CipherBirdError where error.status == .verify {
    print("wrong key, or the message was altered")
}
```

| Status | C constant | Meaning |
|---|---|---|
| `.argument` | `CIPHERBIRD_E_ARGUMENT` (1) | An argument is wrong: a key or nonce of the wrong size, a value out of range, a NUL in a text argument |
| `.verify` | `CIPHERBIRD_E_VERIFY` (2) | A check did not hold: wrong key or passphrase, altered ciphertext, bad signature |
| `.format` | `CIPHERBIRD_E_FORMAT` (3) | Input is malformed: magic, version, length or encoding |
| `.unavailable` | `CIPHERBIRD_E_UNAVAILABLE` (4) | Not in this engine build, or the platform lacks it; see `CipherBird.features` |
| `.noMemory` | `CIPHERBIRD_E_NOMEM` (5) | An allocation failed |
| `.buffer` | `CIPHERBIRD_E_BUFFER` (6) | A caller buffer is too small (C ABI only) |
| `.state` | `CIPHERBIRD_E_STATE` (7) | An object is in the wrong state, such as a stream that already ended |
| `.io` | `CIPHERBIRD_E_IO` (8) | A file could not be read or written |
| `.limit` | `CIPHERBIRD_E_LIMIT` (9) | A size, counter or capacity limit was exceeded |
| `.failed` | `CIPHERBIRD_E_FAILED` (10) | Failed for another reason; the message says which |
| `.internal` | `CIPHERBIRD_E_INTERNAL` (11) | An unexpected internal error |

Verification functions (`...Verify`, `secureEqual`, `argon2idVerifyStr`)
return `false` for a failed check instead of throwing. A newer engine may
add status codes; treat an unknown one as a failure.

## Threads

Every `CipherBird` function is safe to call from any thread or task at the
same time: the engine is thread-safe once initialized, which the wrapper does
exactly once, and each error message belongs to the thread that made the
call. `SecretBytes`, `KeyPair` and
`Encapsulation` are immutable and `Sendable`. `SecretStreamEncryptor`,
`SecretStreamDecryptor` and `CipherBirdRecipe` hold state: use each one
from one thread or task at a time.

## Secrets

- Secret keys, shared secrets and derived keys come back as `SecretBytes`:
  their own allocation, overwritten with zeros (`memset_s`) when the last
  reference goes away, never printed (`description` shows only the size).
- Pass a `SecretBytes` straight to any function that takes a key. To store
  one, for example in the Keychain, take `copyData()`, and keep that copy
  short-lived: Swift does not wipe `Data`.
- The engine wipes every buffer it hands back once the wrapper has copied
  it, and the wrapper wipes its temporary NUL-terminated password copies.
- Plaintexts and signatures are `Data`; clear them yourself if they are
  sensitive.

## What is not wrapped

CipherBirdKit covers what the other main bindings' core APIs cover. The
engine has more; these families are not wrapped in Swift yet:

- Vault and asymmetric vault, keyring and key slots, MolecularVault as a
  standalone call (it is available as a recipe layer), Suite and Suite v2,
  sealed messaging (Flagship and Fortress).
- Session and Session v2 ratchets, Noise XX, HPKE, OPRF, OPAQUE, FROST,
  ECVRF, BBS.
- P-256, secp256k1 and the EVM helpers, Keccak-256, RIPEMD-160.
- Tokens (PASETO v4.local, cb1), SHA-3 and the FIPS provider functions.
- Media entropy, LavaRand, DRBG and Fortuna, steganography and image seals
  (beyond the recipe's carrier), FEC on its own, zstd.

Every one of them is reachable today through the same import, as the C ABI
in `cipherbird_c.h`: call `cipherbird_*`, check the returned `CryptoStatus`,
and free each `CryptoBuffer` with `cipherbird_buffer_free`. The command-line
tools under `bridge/bindings/swift/cli` show the pattern for each family.

## Developing the package

The binary target downloads the release named by `version` in
`Package.swift`. To build and test against the framework committed in the
repository instead (or a framework you built), set `CIPHERBIRD_XCFRAMEWORK`
to its path relative to the repository root:

```bash
export CIPHERBIRD_XCFRAMEWORK=bridge/bindings/cipherbird/ios/cipherbird/CipherBird.xcframework
swift build
swift test
swift run CipherBirdKitExample
```

The tests (`tests/swift/CipherBirdKitTests`) cover known-answer vectors,
round trips, failure statuses, every snippet of this README, and recipe
envelopes sealed by the Node binding. The API reference is the DocC catalog
in `Sources/CipherBirdKit/Documentation.docc`; with Xcode, Product, Build
Documentation, or from the command line:

```bash
CIPHERBIRD_XCFRAMEWORK=bridge/bindings/cipherbird/ios/cipherbird/CipherBird.xcframework xcodebuild docbuild -scheme CipherBird -destination 'generic/platform=macOS' -derivedDataPath .build/docc
```

## Links

- Changelog: [CHANGELOG.md](CHANGELOG.md)
- C ABI v4 and its status codes: [docs/ABI_V4.md](../../docs/ABI_V4.md)
- The C header: [bridge/cipherbird_c.h](../../bridge/cipherbird_c.h)
- Command-line tools and the macOS demo app: [bridge/bindings/swift](../../bridge/bindings/swift)
- Other languages and the engine: [README.md](../../README.md)
- Releasing: [PUBLISHING.md](../../PUBLISHING.md)
- Security policy: [SECURITY.md](../../SECURITY.md)
- License: MIT, [LICENSE](../../LICENSE)
