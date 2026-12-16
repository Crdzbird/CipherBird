# CipherBird for Android

CipherBird for Android and Wear OS apps written in Kotlin or Java: hashing,
authenticated encryption and streams, signatures, key exchange,
post-quantum and hybrid KEMs and signatures, and Argon2id, from the
CipherBird C++ engine. It ships as an AAR with the engine and a small JNI
layer for every common ABI, so there is nothing else to install.

Flutter apps use the `cipherbird` plugin from pub.dev instead; desktop and
server JVMs use [cipherbird-jvm](../cipherbird-jvm/README.md). Do not put
this AAR and the Flutter plugin in one APK: both carry an engine named
`libcipherbird_c.so`.

## Install

```kotlin
dependencies {
    implementation("io.github.crdzbird:cipherbird-android:2.0.3")
}
```

Maven:

```xml
<dependency>
  <groupId>io.github.crdzbird</groupId>
  <artifactId>cipherbird-android</artifactId>
  <version>2.0.3</version>
  <type>aar</type>
</dependency>
```

Requirements: `minSdk` 26 (Android 8.0) or later, `compileSdk` 26 or later,
Java 17 bytecode. The only dependency is the Kotlin standard library (2.5),
which the POM brings in. The consumer R8 rules travel inside the AAR, so a
minified app needs nothing extra.

## Platforms

| ABI | Engine (`libcipherbird_c.so`) | JNI layer (`libcipherbird_jni.so`) | Page alignment |
|---|---|---|---|
| arm64-v8a | in the AAR, 4.2 MB | in the AAR | 16 KB |
| armeabi-v7a | in the AAR, 3.0 MB | in the AAR | engine 4 KB, JNI 16 KB |
| x86_64 (emulators, Chromebooks) | in the AAR, 5.5 MB | in the AAR | 16 KB |
| x86 (32-bit emulators) | not shipped | not shipped | |

How the engine is found: Gradle copies both libraries of every ABI into the
APK (or the App Bundle's per-ABI splits), and `CipherBird()` loads them with
`System.loadLibrary`, so the app does nothing. Google Play's 16 KB page size
rule applies to 64-bit ABIs, which comply. To ship fewer ABIs, filter them in
the app, for example for a watch app on 64-bit watches only:

```kotlin
android { defaultConfig { ndk { abiFilters += "arm64-v8a" } } }
```

Many Wear OS watches run a 32-bit userspace, so keep `armeabi-v7a` unless
the app targets 64-bit watches only.

## Quick start

[`examples/QuickStart.kt`](examples/QuickStart.kt) runs on a device as part
of the instrumented tests (`./gradlew connectedDebugAndroidTest`, see
[Tests](#tests)); call `quickStart()` from your own code to try it:

```kotlin
import cipherbird.CipherBird

fun quickStart(): List<String> {
    val cb = CipherBird()
    val message = "attack at dawn".toByteArray()

    val digest = cb.sha256(message)
    val sha256 = digest.joinToString("") { "%02x".format(it) }

    val key = cb.randomBytes(32)
    val sealed = cb.xchacha20Encrypt(message, key)
    val opened = cb.xchacha20Decrypt(sealed, key)

    val verified = cb.ed25519Keygen().use { signer ->
        val signature = cb.ed25519Sign(message, signer.secretKey)
        cb.ed25519Verify(message, signature, signer.publicKey)
    }
    key.fill(0)
    return listOf("sha256: $sha256", "decrypted: ${String(opened)}", "verified: $verified")
}
```

`CipherBird()` loads and initialises the engine. It is cheap after the first
time and every instance shares the one engine, so create it wherever it is
convenient (or keep one in your dependency graph).

## Recipes

Each snippet uses `val cb = CipherBird()` and is checked on a device by
`src/androidTest/kotlin/cipherbird/ReadmeSnippetsTest.kt`. All inputs and
outputs are `ByteArray`; from Java, the default arguments need every value.

### Hash, MAC and key derivation

```kotlin
val data = "hello".toByteArray()
val sha256 = cb.sha256(data)
val sha512 = cb.sha512(data)
val blake3 = cb.blake3(data)

val macKey = cb.randomBytes(32)
val mac = cb.hmacSha256(data, macKey)
val authentic = cb.hmacSha256Verify(data, mac, macKey)

val subKey = cb.blake3DeriveKey("my-app 2026 file key", macKey)
val hkdfKey = cb.hkdfDerive(macKey, info = "my-app sync".toByteArray())
```

SHA-256 and BLAKE3 give 32 bytes (`blake3(data, outLen)` gives any length),
SHA-512 64. An HMAC-SHA256 key is at least 32 bytes. `hmacSha512`,
`blake3Keyed` and the incremental `blake3Hasher()` are there too.

### Encrypt and decrypt (AEAD)

```kotlin
val key = cb.randomBytes(32)
val header = "invoice 42".toByteArray()
val sealed = cb.xchacha20Encrypt(plaintext, key, aad = header)
val opened = cb.xchacha20Decrypt(sealed, key, aad = header)
```

XChaCha20-Poly1305 with a random 24-byte nonce: the output is nonce,
ciphertext and 16-byte tag. The associated data is authenticated but not
encrypted, and decryption needs the same bytes. A wrong key, a wrong `aad`
or any changed byte throws `CipherBirdException` with status `VERIFY`.
`molecularSealWithKey` and `molecularOpenWithKey` layer three AEADs under
one 32-byte key.

### Encrypt a stream

```kotlin
val streamKey = cb.randomBytes(32)
val chunks = mutableListOf<ByteArray>()
val header = cb.secretStreamEncryptor(streamKey).use { enc ->
    chunks += enc.push("part one".toByteArray())
    chunks += enc.finish("part two".toByteArray())
    enc.header
}
cb.secretStreamDecryptor(streamKey, header).use { dec ->
    for (chunk in chunks) {
        val pulled = dec.pull(chunk)
        if (pulled.isFinal) break
    }
}
```

Send the 24-byte `header` first. Each `pull` fails on a forged, reordered or
dropped chunk; a stream whose last chunk is not `isFinal` was truncated.

### Sign and verify

```kotlin
val signature = cb.ed25519Keygen().use { signer ->
    val sig = cb.ed25519Sign(document, signer.secretKey)
    check(cb.ed25519Verify(document, sig, signer.publicKey))
    sig
}
```

### Passwords with Argon2id

```kotlin
val stored = cb.argon2idHashStr("correct horse battery staple", ops = 2, mem = 64L shl 20)
val ok = cb.argon2idVerifyStr("correct horse battery staple", stored)

val salt = cb.randomBytes(16)
val fileKey = cb.argon2idDerive("correct horse battery staple", salt, keyLen = 32, ops = 3, mem = 64L shl 20)
```

Argon2id costs `ops` passes over `mem` bytes of memory, and every guess an
attacker makes costs the same. Memory is the expensive part for them, so use
as much as the device can spare for one call: 64 MiB (`64L shl 20`) with 2
or 3 passes suits most phones, while a watch or an old 32-bit phone may need
less. Measure on your slowest supported device. The PHC string records its
costs and salt, so `argon2idVerifyStr` needs nothing else; store the salt of
`argon2idDerive` next to what the key protects. `molecularSeal` with a
passphrase takes the same `ops` and `mem` and refuses 0, because the engine's
default would be 1 GiB.

### Key exchange

```kotlin
val sessionKey = cb.x25519Keygen().use { alice ->
    cb.x25519Keygen().use { bob ->
        val shared = cb.x25519SharedSecret(alice.secretKey, bob.publicKey)
        cb.hkdfDerive(shared, info = "chat v1".toByteArray())
    }
}
```

Both sides compute the same shared secret; derive keys from it with
`hkdfDerive` rather than using it directly.

### Post-quantum and hybrid

```kotlin
cb.hybridKemKeygen().use { recipient ->
    cb.hybridKemEncapsulate(recipient.publicKey).use { sent ->
        val received = cb.hybridKemDecapsulate(sent.ciphertext, recipient.secretKey)
        check(received.contentEquals(sent.sharedSecret))
    }
}

cb.hybridSigKeygen().use { signer ->
    val sig = cb.hybridSigSign(document, signer.secretKey)
    check(cb.hybridSigVerify(document, sig, signer.publicKey))
}
```

The hybrid KEM is X25519 plus ML-KEM-768 and the hybrid signature Ed25519
plus ML-DSA-65: each stays secure while either family is unbroken. The plain
FIPS 203 and 204 primitives are `mlKemKeygen`, `mlKemEncapsulate`,
`mlKemDecapsulate`, `mlDsaKeygen`, `mlDsaSign` and `mlDsaVerify`, at
ML-KEM-768 and ML-DSA-65 unless you pass another `MlKemLevel` or
`MlDsaLevel`.

### Decompress zstd safely

```kotlin
val text = cb.zstdDecompress(compressed, maxOutput = 1 shl 20)
```

The engine's bounded decoder never returns more than `maxOutput` bytes and
checks every frame header first. A refused input is a `ZstdException` whose
`refusal` is `MALFORMED`, `TOO_LARGE` or `DICTIONARY`.

## Errors

Engine failures are `cipherbird.CipherBirdException`, a `RuntimeException`.
Branch on `status`, one of the `CipherBirdStatus` codes of the C ABI v4;
`statusName` is the C constant's name and the message is the engine's own
description in plain ASCII.

| Status | Value | Meaning |
|---|---|---|
| `ARGUMENT` | 1 | a key, nonce or length is wrong |
| `VERIFY` | 2 | a tag, signature or MAC did not check; a wrong key or password |
| `FORMAT` | 3 | the input is malformed or truncated |
| `UNAVAILABLE` | 4 | this engine lacks the feature |
| `NOMEM` | 5 | an allocation failed |
| `BUFFER` | 6 | a caller buffer is too small |
| `STATE` | 7 | a handle is in the wrong state |
| `IO` | 8 | a file could not be read or written |
| `LIMIT` | 9 | a size or counter limit was exceeded |
| `FAILED` | 10 | another failure; the message says which |
| `INTERNAL` | 11 | an unexpected internal error |

```kotlin
try {
    cb.xchacha20Decrypt(tampered, key)
} catch (e: CipherBirdException) {
    if (e.status == CipherBirdStatus.VERIFY) Log.w("app", "rejected: ${e.statusName}")
}
```

A wrong argument caught before the native call, such as a 31-byte key or a
text containing U+0000, is `IllegalArgumentException`. Using a closed hasher
or stream is `IllegalStateException`. The `*Verify` methods and
`secureEqual` return `false` when the check does not hold or an argument is
malformed, and throw only when the check could not be made.

## Threads

Every `CipherBird` method is safe from any thread, including the main
thread, although Argon2id and the post-quantum key generation are slow enough
to belong on a background dispatcher. `Blake3Hasher`, `SecretStreamEncryptor`
and `SecretStreamDecryptor` synchronize their own use, so a handle is never
used after it is freed.

## Secrets

- Every input is copied into native memory for the call and that copy is
  wiped afterwards. Every engine result is copied into a Java array, and the
  engine's copy is wiped and freed.
- String passwords and passphrases are encoded to UTF-8 and those bytes are
  wiped after the call; pass a `ByteArray` to avoid the `String` altogether.
- Returned arrays live on the Java heap. Overwrite keys, shared secrets and
  plaintexts with `fill(0)` when done. `CipherBird.KeyPair` and
  `CipherBird.Encaps` are `Closeable`: `use {}` wipes the secret key or the
  shared secret.
- `Blake3Hasher`, `SecretStreamEncryptor` and `SecretStreamDecryptor` hold
  native state, including the stream key. Close them, or use `use {}`. A
  dropped handle is still freed and wiped once the garbage collector finds
  it unreachable, but that can be much later.

## What this AAR does not wrap

It covers the functions above, which are what Android apps have asked for so
far. The engine has more, which the [Dart package](../cipherbird_dart/README.md)
exposes and this AAR does not yet: AES-256-GCM, the committing AEAD and
AES-256-GCM-SIV; BLAKE2b; P-256 (the mobile engines are built without
OpenSSL's EC code, so it is unavailable on Android in any binding);
secp256k1 and BLS; the `Recipe` and `SecurityProfile` pipeline of
cipherbird-jvm; forward error correction, steganography and media entropy;
Box and SealedBox; SLH-DSA, X-Wing and HPKE; Noise XX and the session
ratchet; sealed messaging, the vault and the keyring; FROST, ECVRF, OPRF,
OPAQUE and BBS; PASETO v4, cb1 and the token API; the engine's ABI version
and feature queries. Open an issue if you need one of them on Android.

## API reference and more

- KDoc: the `-javadoc.jar` next to the AAR on Maven Central (javadoc.io
  renders it), or `./gradlew javaDocReleaseGeneration` here.
- [Changelog](CHANGELOG.md)
- The C ABI and its status codes: [docs/ABI_V4.md](../../../docs/ABI_V4.md)
- [Threat model](../../../docs/THREAT_MODEL.md) and
  [security policy](../../../SECURITY.md)
- Source and issues: <https://github.com/Crdzbird/CipherBird>

## Build from source

```bash
scripts/android/build_aar.sh
```

From the repository root, this builds the dependencies and engines for the
three ABIs, stages each engine into `engines/<abi>/` (ignored by git), runs
`./gradlew assembleRelease` and publishes to the local Maven repository in
`build/maven`. With the engines already in `build/android/<abi>/`,
`SKIP_ENGINES=1 scripts/android/build_aar.sh` skips straight to Gradle. The
release engines can also be taken from the Engines workflow's
`engine-android` artifact: copy each `libcipherbird.so` to
`engines/<abi>/libcipherbird_c.so`. It needs the NDK pinned in
`scripts/lib/toolchain_pins.sh` (30.0.16248370), the SDK with platform 36
and CMake 3.22.1, and JDK 17 or later. Outputs:

- `build/outputs/aar/cipherbird-android-release.aar`
- `build/maven/io/github/crdzbird/cipherbird-android/<version>/`, with the
  version in `gradle.properties`

To try a local build in an app, add
`maven { url = uri("/path/to/cipherbird-android/build/maven") }` to the app's
repositories, or depend on the AAR file directly with
`implementation(files("libs/cipherbird-android-release.aar"))` (a file
dependency has no POM, so the app must depend on the Kotlin standard library
itself).

## Tests

```bash
./gradlew testDebugUnitTest lintRelease
ANDROID_SERIAL=emulator-5554 ./gradlew connectedDebugAndroidTest
```

- `src/test`: JVM unit tests against a fake native layer. Every argument check
  refuses before any native call, inputs reach the native layer unchanged,
  password copies are wiped, key holders wipe on close, and handles are freed
  exactly once and refuse use after close.
- `src/androidTest`: on a device or emulator, through the real engine:
  known answers for SHA-256 and SHA-512, HMAC-SHA256 and HMAC-SHA512
  (RFC 4231 case 6), HKDF (RFC 5869), X25519 (RFC 7748), Ed25519 (RFC 8032),
  every case of the official BLAKE3 `test_vectors.json`, and the NIST ACVP
  ML-KEM-768 and ML-DSA-65 vectors; round trips and refusals for every
  family; 64 calls on 8 threads; the quick start and every README snippet.

## License

MIT; see [LICENSE](LICENSE).
