# CipherBird for Android (JNI)

A Kotlin API over the CipherBird engine for plain Android and Wear OS apps
(Kotlin, Jetpack Compose, Views), shipped as an AAR. It is the Android
counterpart of the JVM binding in `bridge/bindings/cipherbird-jvm`, with the
same class, method and result names, but it calls the engine through JNI
because ART has no `java.lang.foreign`, which the JVM binding needs.

Flutter apps keep using the `cipherbird` plugin; this AAR is for native code.

## What is in the AAR

| ABI | `libcipherbird_c.so` (engine) | `libcipherbird_jni.so` (glue) | LOAD alignment |
|---|---|---|---|
| arm64-v8a | 4.9 MB | 33 KB | 16 KB |
| armeabi-v7a | 3.6 MB | 22 KB | engine 4 KB, glue 16 KB |
| x86_64 | 6.3 MB | 32 KB | 16 KB |

- `libcipherbird_c.so` is the unchanged engine that `scripts/android/build_all.sh`
  builds for the Flutter plugin (all 357 `cipherbird_*` functions, its
  dependencies linked in statically). It ships under its SONAME,
  `libcipherbird_c.so`. The Flutter plugin ships the same file renamed to
  `libcipherbird.so`.
- `libcipherbird_jni.so` is the JNI glue in `src/main/cpp`. It links the
  engine dynamically and exports one symbol, `JNI_OnLoad`, which registers
  the native methods of `cipherbird.Jni`.
- Google Play's 16 KB page size rule applies to 64-bit ABIs, and both 64-bit
  engines and every glue library are 16 KB aligned. The 32-bit engine keeps
  the NDK's 4 KB default, which 32-bit devices use.
- Minimum SDK 26. Consumer R8 rules (`consumer-rules.pro`) are inside the AAR,
  so an app that minifies needs nothing extra.
- Runtime dependency: the Kotlin standard library. Nothing else.

## API

```kotlin
import cipherbird.CipherBird

val cb = CipherBird()                      // loads both libraries, initialises the engine

val kp = cb.hybridKemKeygen()              // X25519 + ML-KEM-768
val e = cb.hybridKemEncapsulate(kp.publicKey)
val ss = cb.hybridKemDecapsulate(e.ciphertext, kp.secretKey)

val key = cb.randomBytes(32)
val box = cb.xchacha20Encrypt("hello".toByteArray(), key, aad = "device".toByteArray())
val pt = cb.xchacha20Decrypt(box, key, aad = "device".toByteArray())

val sig = cb.ed25519Sign(message, signing.secretKey)
val ok = cb.hybridSigVerify(message, serverSignature, serverPublicKey)

cb.blake3Hasher().use { h -> chunks.forEach { h.update(it) }; h.finalize() }

cb.secretStreamEncryptor(streamKey).use { enc ->
    send(enc.header)
    send(enc.push(chunk1))
    send(enc.finish(lastChunk))
}
```

| Area | Methods |
|---|---|
| Engine | `init`, `version`, `randomBytes`, `secureEqual` |
| Hashing | `sha256`, `hmacSha256`, `hmacSha256Verify`, `blake3`, `blake3Keyed`, `blake3DeriveKey`, `blake3Hasher` (`update`, `finalize`, `close`) |
| Passwords | `argon2idHashStr`, `argon2idVerifyStr`, `argon2idDerive` |
| AEAD | `xchacha20Encrypt`, `xchacha20Decrypt`, `molecularSeal`, `molecularOpen`, `molecularSealWithKey`, `molecularOpenWithKey` |
| Streams | `secretStreamEncryptor` (`header`, `push`, `finish`), `secretStreamDecryptor` (`pull` returning `PulledChunk`) |
| Signatures | `ed25519Keygen`, `ed25519KeygenFromSeed`, `ed25519Sign`, `ed25519Verify`, `hybridSigKeygen`, `hybridSigSign`, `hybridSigVerify`, `mlDsaKeygen`, `mlDsaSign`, `mlDsaVerify` |
| KEM | `hybridKemKeygen`, `hybridKemEncapsulate`, `hybridKemDecapsulate`, `mlKemKeygen`, `mlKemEncapsulate`, `mlKemDecapsulate` |
| Compression | `zstdDecompress` |

This covers every CipherBird call that ojo's Dart facade
(`ojo_crypto`: `CipherbirdEngine`, `CipherbirdHashSink`,
`CipherbirdSecretStreams`) and its Go server (`internal/native.Library`) make,
apart from P-256: the mobile engines are built with OpenSSL's `no-ec`, so
`cipherbird_p256_available` is 0 on Android and the P-256 calls are left out.

Behaviour:

- Errors from the engine (a wrong key, a forged ciphertext, a malformed input)
  are `CipherBirdException`, a `RuntimeException`. Its `status` is one of the
  `CipherBirdStatus` codes of the C ABI v4 (`ARGUMENT`, `VERIFY`, `FORMAT`,
  `UNAVAILABLE`, ...), `statusName` is the C constant's name such as
  `CIPHERBIRD_E_VERIFY`, and the message is the engine's own description in
  plain ASCII. Branch on `status`, not on the message. A wrong argument
  caught before the native call, such as a 31 byte key, is
  `IllegalArgumentException`. Using a closed hasher or stream is
  `IllegalStateException`. `*Verify` methods and `secureEqual` return `false`
  when the check does not hold or an argument is malformed, and throw
  `CipherBirdException` only when the check could not be made at all.
- Every input is copied into native memory for the call and that copy is
  wiped afterwards. Every engine result is copied into a Java array and then
  wiped and freed by `cipherbird_buffer_free`. String passwords and
  passphrases are encoded to UTF-8 bytes, and those bytes are wiped after the
  call. The returned arrays live on the Java heap, so overwrite secret keys,
  shared secrets and plaintexts with `fill(0)` when you are done with them.
- Text parameters (`context`, passwords, passphrases) must not contain U+0000,
  because the engine takes them as C strings.
- All methods are thread safe. `Blake3Hasher`, `SecretStreamEncryptor` and
  `SecretStreamDecryptor` are `Closeable` and synchronize their own use, so a
  handle is never used after it is freed. Close them, or use `use {}`. A
  handle dropped without `close()` is still freed, and its state wiped, after
  the garbage collector finds it unreachable, but that can be much later.
- `zstdDecompress(src, maxOutput, oneFrame, requireContentSize)` decodes zstd
  frames with the engine's vendored zstd 1.6.0 decoder and never returns more
  than `maxOutput` bytes. A refused input is a `ZstdException`, a
  `CipherBirdException` whose `refusal` is a `ZstdRefusal`: `MALFORMED`
  (status `FORMAT`), `TOO_LARGE` (`LIMIT`) or `DICTIONARY` (`UNAVAILABLE`).
  A v4 engine reports a missing content size, trailing data and a second
  frame as `MALFORMED` too, and its message names which; the
  `NO_CONTENT_SIZE`, `TRAILING_DATA` and `FRAME_COUNT` values remain for
  source compatibility. Every frame header is checked before decoding, so a frame
  that declares more than `maxOutput` costs nothing; a frame that declares no
  size is decoded into a `maxOutput` byte buffer. A cipherpack chunk body is
  read with `oneFrame = true` and `maxOutput` set to the file's `chunk_size`.
- `molecularSeal` takes its Argon2id costs (`ops` passes, `mem` bytes) as
  required arguments and refuses 0. The engine's own default is libsodium's
  SENSITIVE preset, 1 GiB per call, which a watch or a 32-bit phone cannot
  spare. `ops = 3, mem = 64L shl 20` (64 MiB) suits most phones; a watch may
  need less. `mem` must be a multiple of 1024.

## Build

```bash
scripts/android/build_aar.sh
```

That builds the dependencies and engines for the three ABIs
(`build_all.sh arm64-v8a armeabi-v7a x86_64`), stages each engine into
`engines/<abi>/` (ignored by git), runs `./gradlew assembleRelease` and
publishes to a local Maven repository in `build/maven`. With the engines
already in `build/android/<abi>/`, `SKIP_ENGINES=1 scripts/android/build_aar.sh`
skips straight to Gradle. It needs the NDK pinned in
`scripts/lib/toolchain_pins.sh` (30.0.16248370), the SDK with platform 36 and
CMake 3.22.1, and JDK 17 or later. Outputs:

- `build/outputs/aar/cipherbird-android-release.aar`
- `build/maven/io/github/crdzbird/cipherbird-android/1.6.0/`

## Using it from an app

Either form works; ojo's Wear OS app can use the first.

**Local Maven repository.** In the app's `settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven { url = uri("/path/to/cryptolib/bridge/bindings/cipherbird-android/build/maven") }
    }
}
```

and in the module:

```kotlin
dependencies {
    implementation("io.github.crdzbird:cipherbird-android:1.6.0")
}
```

The Kotlin standard library comes in through the POM.

**File dependency.** Copy the AAR into the app (for example `libs/`) and:

```kotlin
dependencies {
    implementation(files("libs/cipherbird-android-release.aar"))
}
```

A file dependency carries no POM, so the app must already depend on the
Kotlin standard library (every Kotlin app does).

To ship one ABI only, filter in the app, for example a Wear OS app on 64-bit
watches only: `android { defaultConfig { ndk { abiFilters += "arm64-v8a" } } }`.
Many Wear OS watches run a 32-bit userspace, so keep `armeabi-v7a` unless the
app targets 64-bit watches only.

Do not put this AAR and the Flutter `cipherbird` plugin in the same APK: both
carry an engine with the SONAME `libcipherbird_c.so`.

## Tests

```bash
./gradlew testDebugUnitTest
ANDROID_SERIAL=emulator-5554 ./gradlew connectedDebugAndroidTest
```

- `src/test`: JVM unit tests against a fake native layer. Every argument check
  refuses before any native call, inputs reach the native layer unchanged,
  password copies are wiped, and handles are freed exactly once and refuse use
  after close.
- `src/androidTest`: on a device or emulator, through the real engine:
  - known answers: SHA-256 (`tests/test_hash.cpp`), Ed25519 RFC 8032 test 1
    (`tests/test_kat.cpp`), HMAC-SHA256 RFC 4231 case 6, every case of the
    official BLAKE3 `test_vectors.json` (plain, keyed, derive_key, extended
    output and incremental), extracted at build time from the pinned
    `third_party/android/src/blake3-1.8.9.tar.gz`, and the NIST ACVP
    ML-KEM-768 decapsulation and ML-DSA-65 verification vectors from
    `tests/vectors/pqc_kat_vectors.hpp`, read on the device from the asset
    packaged straight from `tests/vectors`;
  - round trips and refusals: hybrid KEM, hybrid signature (each half
    broken separately), Ed25519, ML-KEM and ML-DSA at every level,
    XChaCha20-Poly1305, SecretStream (order, key, final tag), MolecularVault,
    Argon2id, and 64 calls on 8 threads.
