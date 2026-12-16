# CipherBird for the JVM

CipherBird for Java and Kotlin: hashing, authenticated encryption,
signatures, key exchange, post-quantum and hybrid KEMs and signatures,
Argon2id and layered "recipes", from the CipherBird C++ engine. It calls the
engine through the Foreign Function and Memory API, and the jar carries the
engines for macOS, Linux and Windows, so there is nothing else to install.

For Android use [cipherbird-android](../cipherbird-android/README.md)
instead: ART has no Foreign Function and Memory API.

## Install

Java 22 or later (the Foreign Function and Memory API is final from 22).

Gradle (Kotlin DSL):

```kotlin
dependencies {
    implementation("io.github.crdzbird:cipherbird-jvm:2.0.0")
}
```

Maven:

```xml
<dependency>
  <groupId>io.github.crdzbird</groupId>
  <artifactId>cipherbird-jvm</artifactId>
  <version>2.0.0</version>
</dependency>
```

The only runtime dependency is the JDK. Run your program with
`--enable-native-access=ALL-UNNAMED`; without it the JDK prints a warning on
the first native call, and a future JDK will refuse the call. In Gradle:

```kotlin
application { applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED") }
tasks.test { jvmArgs("--enable-native-access=ALL-UNNAMED") }
```

For an executable jar, put `Enable-Native-Access: ALL-UNNAMED` in its
manifest instead.

## Platforms

| OS | Architecture | Engine |
|---|---|---|
| macOS 12 or later | arm64 (Apple silicon) | in the jar |
| macOS | x64 (Intel) | in the jar |
| Linux (glibc) | x64 | in the jar |
| Linux (glibc) | arm64 | in the jar |
| Windows | x64 | in the jar |
| anything else | | build it, see below |

How the engine is found, in order:

1. the `cipherbird.path` system property, if set
   (`-Dcipherbird.path=/opt/cipherbird/libcipherbird.so`);
2. the `CIPHERBIRD_LIBRARY` environment variable, if set;
3. the engine packed in the jar under `/native/<os>-<arch>/`
   (`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`,
   `windows-x64`), copied once per process to a temporary file and loaded
   from there.

On another platform (Linux on musl, FreeBSD, 32-bit), build the engine from
the [repository](https://github.com/Crdzbird/CipherBird) (its README lists
the dependencies) with `cmake --preset release && cmake --build build/release`
and point `CIPHERBIRD_LIBRARY` at the `build/release/libcipherbird_c` library
it produces.

## Quick start

[`examples/QuickStart.java`](examples/QuickStart.java), runnable from this
directory with `./gradlew quickStart`:

```java
import cipherbird.CipherBird;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

public final class QuickStart {
    public static void main(String[] args) {
        try (CipherBird cb = new CipherBird()) {
            byte[] message = "attack at dawn".getBytes(StandardCharsets.UTF_8);

            byte[] digest = cb.sha256(message);
            System.out.println("sha256:    " + HexFormat.of().formatHex(digest));

            byte[] key = cb.randomBytes(32);
            byte[] sealed = cb.xchacha20Encrypt(message, key);
            byte[] opened = cb.xchacha20Decrypt(sealed, key);
            System.out.println("decrypted: " + new String(opened, StandardCharsets.UTF_8));

            try (CipherBird.KeyPair signer = cb.ed25519Keygen()) {
                byte[] signature = cb.ed25519Sign(message, signer.secretKey());
                System.out.println("verified:  " + cb.ed25519Verify(message, signature, signer.publicKey()));
            }
        }
    }
}
```

The same in Kotlin, [`examples/QuickStart.kt`](examples/QuickStart.kt):

```kotlin
import cipherbird.CipherBird

fun main() {
    CipherBird().use { cb ->
        val message = "attack at dawn".toByteArray()

        val key = cb.randomBytes(32)
        val sealed = cb.xchacha20Encrypt(message, key)
        println("decrypted: " + String(cb.xchacha20Decrypt(sealed, key)))

        cb.ed25519Keygen().use { signer ->
            val signature = cb.ed25519Sign(message, signer.secretKey())
            println("verified:  " + cb.ed25519Verify(message, signature, signer.publicKey()))
        }
    }
}
```

[`examples/RecipeDemo.kt`](examples/RecipeDemo.kt) is a longer Kotlin tour
of recipes, custom layers, key sources and signature schemes.

## Recipes

Each snippet below runs inside `try (CipherBird cb = new CipherBird()) { ... }`
and is checked by `src/test/java/cipherbird/ReadmeSnippetsTest.java`. All
inputs and outputs are `byte[]`.

### Hash and MAC

```java
byte[] data = "hello".getBytes(StandardCharsets.UTF_8);
byte[] sha256 = cb.sha256(data);
byte[] sha512 = cb.sha512(data);
byte[] blake2b = cb.blake2b(data);
byte[] blake3 = cb.blake3(data);

byte[] macKey = cb.randomBytes(32);
byte[] mac = cb.hmacSha256(data, macKey);
boolean authentic = cb.hmacSha256Verify(data, mac, macKey);
```

SHA-256 and BLAKE3 give 32 bytes, SHA-512 and BLAKE2b 64; `cb.blake3(data, n)`
gives any length. An HMAC-SHA256 key is at least 32 bytes. `hmacSha512`,
`blake2b(data, key)` and `blake3Keyed(data, key)` are the other MACs, and
`blake3DeriveKey(context, material)` derives keys.

### Encrypt and decrypt (AEAD)

```java
byte[] key = cb.randomBytes(32);
byte[] header = "invoice 42".getBytes(StandardCharsets.UTF_8);
byte[] sealed = cb.xchacha20Encrypt(plaintext, key, header);
byte[] opened = cb.xchacha20Decrypt(sealed, key, header);
```

The output is nonce (24 bytes), ciphertext and tag (16 bytes); the nonce is
random, so encrypting twice gives different bytes. The associated data
(`header`) is authenticated but not encrypted; decryption needs the same
bytes. A wrong key, a wrong header or any changed byte throws
`CipherBirdException` with status `VERIFY`. `aes256gcmEncrypt` and
`aes256gcmDecrypt` work the same way on CPUs with AES instructions (check
`cb.aes256gcmAvailable()`); `committingEncrypt` binds the ciphertext to one
key; `molecularSealWithKey` layers three AEADs under one 32-byte key.

### Sign and verify

```java
try (CipherBird.KeyPair signer = cb.ed25519Keygen()) {
    byte[] signature = cb.ed25519Sign(document, signer.secretKey());
    boolean valid = cb.ed25519Verify(document, signature, signer.publicKey());
}
```

`p256GenerateKey`, `p256Sign(secretKey, message)` and
`p256Verify(publicKey, message, signature)` give ES256 (ECDSA P-256 with
SHA-256, 64-byte r || s signatures); `secp256k1Sign(digest, secretKey)`
signs a 32-byte digest for Bitcoin and Ethereum; `blsSign` and `blsVerify`
give BLS12-381 signatures.

### Passwords with Argon2id

```java
String stored = cb.argon2idHashStr("correct horse battery staple", 2, 64L * 1024 * 1024);
boolean ok = cb.argon2idVerifyStr("correct horse battery staple", stored);

byte[] salt = cb.randomBytes(16);
byte[] fileKey = cb.argon2idDerive("correct horse battery staple", salt, 32, 3, 256L * 1024 * 1024);
```

Argon2id costs `ops` passes over `memoryBytes` of memory, and each guess an
attacker makes costs the same. Memory is the expensive part for them, so use
as much as the slowest device you support can spare per call: 2 passes over
64 MiB suits interactive logins, 3 over 256 MiB suits
encryption keys, 4 over 1 GiB suits rare, high-value secrets. The PHC string
records its own costs and salt, so `argon2idVerifyStr` needs nothing else.
Store the salt of `argon2idDerive` next to what the key protects.

### Key exchange

```java
try (CipherBird.KeyPair alice = cb.x25519Keygen(); CipherBird.KeyPair bob = cb.x25519Keygen()) {
    byte[] shared = cb.x25519SharedSecret(alice.secretKey(), bob.publicKey());
    byte[] sessionKey = cb.hkdfDerive(shared, new byte[0], "chat v1".getBytes(StandardCharsets.UTF_8), 32);
}
```

Both sides compute the same `shared`; derive keys from it with `hkdfDerive`
rather than using it directly.

### Post-quantum and hybrid

```java
try (CipherBird.KeyPair recipient = cb.hybridKemKeygen();
     CipherBird.Encaps sent = cb.hybridKemEncapsulate(recipient.publicKey())) {
    byte[] received = cb.hybridKemDecapsulate(sent.ciphertext(), recipient.secretKey());
}

try (CipherBird.KeyPair signer = cb.hybridSigKeygen()) {
    byte[] signature = cb.hybridSigSign(document, signer.secretKey());
    boolean valid = cb.hybridSigVerify(document, signature, signer.publicKey());
}
```

The hybrid KEM is X25519 plus ML-KEM-768, and the hybrid signature is Ed25519
plus ML-DSA-65: each stays secure while either of its two families is
unbroken. The plain post-quantum primitives are `mlKemKeygen`,
`mlKemEncapsulate`, `mlKemDecapsulate` (FIPS 203) and `mlDsaKeygen`,
`mlDsaSign`, `mlDsaVerify` (FIPS 204), at ML-KEM-768 and ML-DSA-65 by
default, or at the `MlKemLevel` and `MlDsaLevel` you pass.

### A recipe: layered encryption in one envelope

```java
try (CipherBird.KeyPair author = cb.ed25519Keygen()) {
    Recipe recipe = cb.recipe(SecurityProfile.HIGH)
            .withPassphrase("correct horse battery staple")
            .signedBy(author.secretKey(), SignatureAlgorithm.ED25519)
            .verifiedBy(author.publicKey());
    byte[] envelope = recipe.seal(plaintext);
    byte[] back = recipe.open(envelope);
}
```

A recipe derives a separate key for every layer, authenticates its own
description in every layer, and writes an envelope that opens in the Dart,
Flutter, Go, Node, Swift, .NET, Python, Ruby and Rust bindings too.
`recipe.describe()` prints what it does. See the `Recipe` and `SecurityProfile` Javadoc.

## Errors

A failed engine call throws `cipherbird.CipherBirdException`, a
`RuntimeException`. Branch on `status()`, one of the `CipherBirdStatus`
codes of the C ABI v4; `statusName()` is the C constant's name and the
message is the engine's own description in plain ASCII.

| Status | Value | Meaning |
|---|---|---|
| `OK` | 0 | success (never thrown) |
| `ARGUMENT` | 1 | a key, nonce or length is wrong |
| `VERIFY` | 2 | a tag, signature or MAC did not check; a wrong key or password |
| `FORMAT` | 3 | the input is malformed or truncated |
| `UNAVAILABLE` | 4 | this engine or CPU lacks the feature |
| `NOMEM` | 5 | an allocation failed |
| `BUFFER` | 6 | a caller buffer is too small |
| `STATE` | 7 | a handle is in the wrong state |
| `IO` | 8 | a file could not be read or written |
| `LIMIT` | 9 | a size or counter limit was exceeded |
| `FAILED` | 10 | another failure; the message says which |
| `INTERNAL` | 11 | an unexpected internal error |

```java
try {
    cb.xchacha20Decrypt(tampered, key);
} catch (CipherBirdException e) {
    if (e.status() == CipherBirdStatus.VERIFY) {
        System.out.println("rejected: " + e.statusName());
    }
}
```

The `*Verify` methods and `secureEqual` return `false` when the check does
not hold or an argument is malformed, and throw only when the check could
not be made. A text argument containing U+0000 (a password, a BLAKE3
context) or a digest of the wrong size is refused with
`IllegalArgumentException` before the engine is called; a `null` argument
throws `NullPointerException`; a call on a closed `CipherBird` throws
`IllegalStateException`.

## Threads

One `CipherBird` may be shared by any number of threads: every call gets its
own native memory, and the engine is thread safe. Close it once, when no call
is in progress; each instance holds a reference on the loaded engine, and
creating several is cheap after the first. A `Recipe` is not thread safe
while you build it; once built it may seal and open from several threads.

## Secrets

- Every input is copied into native memory for the call, and that copy is
  overwritten with zeros afterwards. Every engine result is copied into a
  Java array, and the engine's copy is wiped and freed.
- Returned arrays live on the Java heap, which the garbage collector may
  copy. Overwrite secret keys, shared secrets and plaintexts with
  `Arrays.fill(bytes, (byte) 0)` when done.
- `CipherBird.KeyPair` and `CipherBird.Encaps` are `AutoCloseable`: closing
  them wipes the secret key or the shared secret. Use try-with-resources in
  Java and `use {}` in Kotlin.
- A Java `String` cannot be wiped. The password methods take a `byte[]`
  overload too, and wipe their own UTF-8 copy either way.

## What this binding does not wrap

The JVM binding covers the functions above. The engine has more, which the
[Dart package](../cipherbird_dart/README.md) and the Node package expose and
this one does not yet: SecretStream and the incremental BLAKE3 hasher; Box and
SealedBox; HKDF extract and expand as separate steps; MolecularVault with a
passphrase; AES-256-GCM-SIV, SHA-3, Keccak-256 and RIPEMD-160; P-256 ECDH and
PKCS#8 import; BLS aggregation; SLH-DSA; X-Wing; HPKE; Noise XX; the session
ratchet; sealed messaging (Flagship and Fortress); the vault and keyring;
FROST, ECVRF, OPRF, OPAQUE and BBS; PASETO v4, cb1 and the token API; zstd;
media entropy beyond `keyFromFileDeterministic`; the FIPS provider
functions. Use one of those bindings, or open an issue, if you need them on
the JVM.

## API reference and more

- Javadoc: the `-javadoc.jar` next to the jar on Maven Central (javadoc.io
  renders it), or `./gradlew javadoc` here into `build/docs/javadoc`.
- [Changelog](CHANGELOG.md)
- The C ABI and its status codes: [docs/ABI_V4.md](../../../docs/ABI_V4.md)
- [Threat model](../../../docs/THREAT_MODEL.md) and
  [security policy](../../../SECURITY.md)
- Source and issues: <https://github.com/Crdzbird/CipherBird>

## Build from source

```bash
CIPHERBIRD_LIBRARY=/path/to/libcipherbird.dylib ./gradlew build javadoc
```

`check` runs the unit tests, the smoke checks (`smoke`), the recipe checks
and interop harness (`recipes`) and the quick start (`quickStart`).
`scripts/release/stage_desktop.sh jvm .` from the repository root stages the
five engines into `native/` for a jar that carries them.

## License

MIT; see [LICENSE](LICENSE).
