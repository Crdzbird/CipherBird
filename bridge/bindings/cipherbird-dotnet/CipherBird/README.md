# CipherBird for .NET

CipherBird is a native cryptography engine (libsodium, liboqs, OpenSSL
libcrypto, BLAKE3 and blst behind one C ABI), and this package is its .NET
binding: hashing, password hashing, authenticated encryption, classical,
post-quantum and hybrid signatures and key exchange, BLS aggregation and
composable sealed envelopes, through P/Invoke with the engine bundled for
each desktop platform.

The names follow the other CipherBird bindings (`Sha256`, `XChaCha20Encrypt`,
`MlKemKeygen`, ...), and an envelope sealed by a `Recipe` here opens in the
Dart, Node, Go, Swift, Java, Python, Ruby and Rust bindings.

## Install

```bash
dotnet add package CipherBird
```

Requires .NET 8 or later. The package carries the engine under
`runtimes/<rid>/native/`; the .NET runtime picks the one for the machine.

| Runtime identifier | Engine in the package |
|---|---|
| `osx-arm64` (Apple silicon) | `runtimes/osx-arm64/native/libcipherbird.dylib` |
| `osx-x64` (Intel macOS) | `runtimes/osx-x64/native/libcipherbird.dylib` |
| `linux-x64`, `linux-arm64` (glibc 2.35 or later) | `runtimes/linux-<arch>/native/libcipherbird.so` |
| `win-x64` | `runtimes/win-x64/native/cipherbird.dll` |

Each engine is the attested build of the repository's Engines workflow. On
any other platform (Alpine/musl, Windows on Arm, 32-bit), build the engine
from the repository (`cmake --preset release`, then `cmake --build
build/release`) and set the `CIPHERBIRD_LIBRARY` environment variable to the
path of `build/release/libcipherbird_c` (`.so`, `.dylib` or `.dll`); the
variable also overrides the bundled engine anywhere else.

## Quick start

```csharp
using System.Text;
using CipherBirdNet;

CipherBird.Init();

byte[] digest = CipherBird.Sha256("hello"u8);
Console.WriteLine(Convert.ToHexString(digest));

byte[] key = CipherBird.RandomBytes(32);
byte[] sealedBytes = CipherBird.XChaCha20Encrypt("attack at dawn"u8, key);
byte[] opened = CipherBird.XChaCha20Decrypt(sealedBytes, key);
Console.WriteLine(Encoding.UTF8.GetString(opened));

using KeyPair signer = CipherBird.Ed25519Keygen();
byte[] signature = CipherBird.Ed25519Sign("release 2.0.0"u8, signer.SecretKey);
Console.WriteLine(CipherBird.Ed25519Verify("release 2.0.0"u8, signature, signer.PublicKey));
```

Everything is a static method of `CipherBird` in the `CipherBirdNet`
namespace. Byte inputs are `ReadOnlySpan<byte>`, so a `byte[]`, a slice, a
`stackalloc` buffer or a `"text"u8` literal all work; results are new
`byte[]` arrays. Call `CipherBird.Init()` once at startup; it is safe to call
again.

The runnable example program is
[`CipherBird.Demo`](https://github.com/Crdzbird/CipherBird/tree/main/bridge/bindings/cipherbird-dotnet/CipherBird.Demo):
every snippet in this README is code from it, and a test checks that they
stay identical.

## Recipes

### Hashing and MACs

```csharp
byte[] data = "some bytes"u8.ToArray();
byte[] sha256 = CipherBird.Sha256(data);
byte[] sha512 = CipherBird.Sha512(data);
byte[] blake2b = CipherBird.Blake2b(data);
byte[] blake3 = CipherBird.Blake3(data, outputLength: 64);

byte[] macKey = CipherBird.RandomBytes(32);
byte[] mac = CipherBird.HmacSha256(data, macKey);
bool authentic = CipherBird.HmacSha256Verify(data, mac, macKey);
bool sameTag = CipherBird.SecureEqual(mac, CipherBird.HmacSha256(data, macKey));
```

`Blake2b` and `Blake3Keyed` take an optional key; the `*Verify` methods and
`SecureEqual` compare in constant time. HMAC-SHA-256 keys must be at least 32
bytes.

### Authenticated encryption

```csharp
byte[] key = CipherBird.RandomBytes(32);
byte[] header = "invoice 42"u8.ToArray();

byte[] box = CipherBird.XChaCha20Encrypt("amount: 100"u8, key, aad: header);
byte[] plain = CipherBird.XChaCha20Decrypt(box, key, aad: header);

if (CipherBird.Aes256GcmAvailable())
{
    byte[] gcm = CipherBird.Aes256GcmEncrypt(plain, key, header);
    plain = CipherBird.Aes256GcmDecrypt(gcm, key, header);
}

byte[] committed = CipherBird.CommittingEncrypt(plain, key, header);
```

Each call draws a fresh random nonce and puts it in front of the
ciphertext, so one 32-byte key can seal any number of messages. The
associated data (`aad`) is authenticated but not encrypted, and must be the
same to decrypt. Decryption fails closed with `CipherBirdStatus.Verify`.
`CommittingEncrypt` makes the ciphertext open under exactly one key;
`MolecularSealWithKey` cascades two cipher families under a committing layer.

### Passwords (Argon2id)

```csharp
string stored = CipherBird.Argon2idHashStr("correct horse battery staple");
bool ok = CipherBird.Argon2idVerifyStr("correct horse battery staple", stored);

byte[] salt = CipherBird.RandomBytes(16);
byte[] fileKey = CipherBird.Argon2idDerive("correct horse battery staple", salt,
                                           keyLength: 32, ops: 3, memoryBytes: 256UL * 1024 * 1024);
```

`Argon2idHashStr` returns a PHC string (`$argon2id$v=19$m=...,t=...,p=1$...`)
with a random salt and the costs inside it; store it and check logins with
`Argon2idVerifyStr`. `Argon2idDerive` turns a passphrase into a key; keep the
16-byte salt next to what the key protects.

The two costs: `memoryBytes` is how much memory each guess needs and is what
makes guessing expensive on GPUs and ASICs; `ops` is the number of passes
over that memory and scales the CPU time. The defaults
(`CipherBird.Argon2idDefaultOps` = 2, `CipherBird.Argon2idDefaultMemory` = 64
MiB) take well under a second on a desktop. Raise memory first, as far as
the slowest device that must verify can afford; 256 MiB to 1 GiB suits data
at rest.

### Key derivation

```csharp
byte[] sharedSecret = CipherBird.RandomBytes(32);
byte[] salt = CipherBird.RandomBytes(32);
byte[] encryptionKey = CipherBird.HkdfDerive(sharedSecret, salt, "myapp v1 encryption"u8, 32);
byte[] macKey = CipherBird.HkdfDerive(sharedSecret, salt, "myapp v1 mac"u8, 32);
byte[] subkey = CipherBird.Blake3DeriveKey("myapp 2026-12 session key", sharedSecret);
```

`HkdfDerive` is HKDF-SHA-256 (RFC 5869); `HkdfExtract` and `HkdfExpand` are
the two halves. Use a different `info` for every purpose.

### Signatures

```csharp
byte[] message = "transfer 100 to alice"u8.ToArray();

using KeyPair ed = CipherBird.Ed25519Keygen();
bool edOk = CipherBird.Ed25519Verify(message, CipherBird.Ed25519Sign(message, ed.SecretKey), ed.PublicKey);

using KeyPair es256 = CipherBird.P256GenerateKey();
byte[] jwsSignature = CipherBird.P256Sign(es256.SecretKey, message);
bool p256Ok = CipherBird.P256Verify(es256.PublicKey, message, jwsSignature);

using KeyPair pq = CipherBird.MlDsaKeygen(MlDsaLevel.Level65);
bool pqOk = CipherBird.MlDsaVerify(message, CipherBird.MlDsaSign(message, pq.SecretKey), pq.PublicKey);

using KeyPair hybrid = CipherBird.HybridSigKeygen();
bool hybridOk = CipherBird.HybridSigVerify(message, CipherBird.HybridSigSign(message, hybrid.SecretKey), hybrid.PublicKey);
```

| Scheme | Public key | Signature | Notes |
|---|---|---|---|
| Ed25519 | 32 | 64 | secret key 64 bytes; `Ed25519KeygenFromSeed` for a 32-byte seed |
| P-256 ECDSA (ES256) | 65 | 64 (r \|\| s) | the JWS form, verifiable by .NET's `ECDsa`; `P256PrivateKeyFromPem` reads an Apple .p8 key |
| ML-DSA-44 / 65 / 87 (FIPS 204) | 1312 / 1952 / 2592 | 2420 / 3309 / 4627 | post-quantum; pass the same `MlDsaLevel` to all three calls |
| Hybrid Ed25519 + ML-DSA-65 | 1984 | 3373 | a forgery needs breaking both |

`P256Sign` and `P256Verify` take the key first, as in the other bindings.

### Key exchange and post-quantum KEMs

```csharp
using KeyPair alice = CipherBird.X25519Keygen();
using KeyPair bob = CipherBird.X25519Keygen();
byte[] aliceSecret = CipherBird.X25519SharedSecret(alice.SecretKey, bob.PublicKey);
byte[] bobSecret = CipherBird.X25519SharedSecret(bob.SecretKey, alice.PublicKey);
byte[] sessionKey = CipherBird.HkdfDerive(aliceSecret, info: "chat v1"u8);

using KeyPair recipient = CipherBird.MlKemKeygen(MlKemLevel.Level768);
using Encapsulation sent = CipherBird.MlKemEncapsulate(recipient.PublicKey);
byte[] received = CipherBird.MlKemDecapsulate(sent.Ciphertext, recipient.SecretKey);

using KeyPair hybrid = CipherBird.HybridKemKeygen();
var (ciphertext, senderKey) = CipherBird.HybridKemEncapsulate(hybrid.PublicKey);
byte[] recipientKey = CipherBird.HybridKemDecapsulate(ciphertext, hybrid.SecretKey);
byte[] box = CipherBird.XChaCha20Encrypt("post-quantum hello"u8, senderKey);
```

A KEM works in one direction: the sender encapsulates to the recipient's
public key and sends the ciphertext; both ends then hold the same 32-byte
secret. ML-KEM (FIPS 203) comes in `Level512`, `Level768` (default) and
`Level1024`. The hybrid KEM combines X25519 and ML-KEM-768 and stays secure
while either holds; it is CipherBird's own combiner, not X-Wing or a TLS
hybrid.

### BLS signature aggregation

```csharp
KeyPair[] validators = { CipherBird.BlsKeygen(), CipherBird.BlsKeygen(), CipherBird.BlsKeygen() };
byte[][] votes = { "block 1 by v0"u8.ToArray(), "block 1 by v1"u8.ToArray(), "block 1 by v2"u8.ToArray() };
byte[][] signatures = validators.Select((v, i) => CipherBird.BlsSign(votes[i], v.SecretKey)).ToArray();
byte[] aggregate = CipherBird.BlsAggregate(signatures);
byte[][] publicKeys = validators.Select(v => v.PublicKey).ToArray();
Console.WriteLine(CipherBird.BlsAggregateVerify(votes, publicKeys, aggregate));
```

BLS12-381 in the basic scheme: public keys 48 bytes, signatures 96 bytes, and
any number of signatures over distinct messages aggregate into one.

### Sealed envelopes (Recipe)

```csharp
byte[] key = CipherBird.RandomBytes(32);
byte[] envelope = CipherBird.NewRecipe(SecurityProfile.High).WithKey(key).Seal("ledger"u8);
byte[] ledger = CipherBird.NewRecipe(SecurityProfile.High).WithKey(key).Open(envelope);

var byPassphrase = CipherBird.NewRecipe().WithPassphrase("correct horse battery staple");
byte[] locked = byPassphrase.Seal("diary"u8);

using KeyPair author = CipherBird.Ed25519Keygen();
byte[] signedEnvelope = CipherBird.MaximumSecurity().WithKey(key).SignedBy(author.SecretKey).Seal("contract"u8);
byte[] contract = CipherBird.MaximumSecurity().WithKey(key).VerifiedBy(author.PublicKey).Open(signedEnvelope);
```

A `Recipe` seals data under a `SecurityProfile`: `Balanced` (XChaCha20-Poly1305,
Argon2id at 64 MiB), `High` (adds AES-256-GCM, 256 MiB) or `Maximum` (adds a
key-committing layer, 512 MiB). The envelope records its layers, salt and
costs, so opening needs only the key, and every layer gets its own
HKDF-derived key. Options: `WithKeyFile` (a media file is the key),
`WithLayers`/`AddLayer`, `SignedBy`/`VerifiedBy` with Ed25519 or the hybrid
signature, `WithFec` (forward error correction), `SealIntoCarrier`
(steganography) and `Describe()`. `ProtectionLayer`, `CascadeLayer`,
`KeySource` and `SignatureScheme` can be subclassed with ids 128 to 255.

## Errors

```csharp
byte[] key = CipherBird.RandomBytes(32);
byte[] box = CipherBird.XChaCha20Encrypt("hi"u8, key);
box[^1] ^= 1;
try
{
    CipherBird.XChaCha20Decrypt(box, key);
}
catch (CipherBirdException e) when (e.Status == CipherBirdStatus.Verify)
{
    Console.WriteLine($"rejected: {e.StatusName}");
}
```

Every failure throws `CipherBirdException`. Its `Status` is one of the C ABI
v4 status codes (see
[docs/ABI_V4.md](https://github.com/Crdzbird/CipherBird/blob/main/docs/ABI_V4.md)),
`StatusName` is the C name and `Message` is the engine's description. Branch
on `Status`, never on the message:

| `CipherBirdStatus` | C name | Typical cause |
|---|---|---|
| `Argument` | `CIPHERBIRD_E_ARGUMENT` | a key, nonce or salt of the wrong size, an unknown selector |
| `Verify` | `CIPHERBIRD_E_VERIFY` | a wrong key, a modified ciphertext, a signature that does not hold |
| `Format` | `CIPHERBIRD_E_FORMAT` | input that is not what it claims to be (bad envelope, bad key encoding) |
| `Unavailable` | `CIPHERBIRD_E_UNAVAILABLE` | the engine was built without that family (`CipherBird.Has(EngineFeature.X)` tells) |
| `NoMemory`, `Buffer`, `State`, `Io`, `Limit`, `Failed`, `Internal` | `CIPHERBIRD_E_NOMEM` ... | resources, files, size limits and the rest |

Methods that return `bool` (`Ed25519Verify`, `MlDsaVerify`, `HmacSha256Verify`,
`P256Verify`, `BlsVerify`, `Argon2idVerifyStr`, `SecureEqual`, ...) answer
`false` for a check that does not hold and for malformed input, and throw
only when the check could not be made. Negative lengths throw
`ArgumentOutOfRangeException`; a passphrase containing a NUL character
throws `ArgumentException`. `Init` throws `DllNotFoundException` when no
engine is found and `CipherBirdException` (`Unavailable`) when the engine
speaks another C ABI major version than `CipherBird.AbiMajor` (4).

## Thread safety

After `Init()`, every `CipherBird` method may be called from any number of
threads at once; the engine keeps its error message per thread, and the
exception is built on the calling thread. A `Recipe` is a builder: configure
it on one thread, after which `Seal` and `Open` may run concurrently.
`ProtectionLayer.Register` is thread-safe.

## Secrets

- `KeyPair` (from every key generator) and `Encapsulation` (from the KEMs)
  are `IDisposable`: disposing overwrites the secret key or shared secret
  with zeros. They deconstruct: `var (publicKey, secretKey) = CipherBird.Ed25519Keygen();`.
- `SecretBytes` wraps any other secret; `Dispose` zeroes it and later access
  throws `ObjectDisposedException`. Its `AsSpan()` goes straight into any method.
- The engine wipes every buffer it frees, and the binding clears its own
  copies of passphrases. A .NET `string` cannot be wiped, so prefer the
  `ReadOnlySpan<byte>` overload of `Argon2idDerive` for passphrases you hold
  as bytes.

```csharp
using SecretBytes key = SecretBytes.Take(CipherBird.RandomBytes(32));
byte[] box = CipherBird.XChaCha20Encrypt("short-lived"u8, key.AsSpan());

using (KeyPair pair = CipherBird.X25519Keygen())
{
    Console.WriteLine($"{box.Length} {pair.SecretKey.Length}");
}
```

## What this package wraps, and what it does not

Wrapped: SHA-256, SHA-512, BLAKE2b, BLAKE3 (plain, keyed, key derivation),
HMAC-SHA-256/512, HKDF-SHA-256, Argon2id (PHC strings and key derivation),
random bytes, constant-time comparison, XChaCha20-Poly1305, AES-256-GCM,
key-committing AEAD, MolecularVault under a raw key, Ed25519, X25519, P-256
ECDSA with PKCS#8 import, ML-KEM, ML-DSA, the hybrid KEM and hybrid
signature, BLS12-381 sign/verify/aggregate, the Recipe envelopes, a
deterministic key from a media file, steganography embed/extract and forward
error correction.

Not wrapped yet (the engine has them, and the Dart and Node bindings expose
them): SLH-DSA, X-Wing, the sntrup761 hybrid KEM, Box and SealedBox,
SecretStream (streaming AEAD), incremental BLAKE3, SHA-3, Keccak-256 and
RIPEMD-160, secp256k1 and the EVM helpers, vaults, MolecularVault under a
passphrase, the keyring, sealed messaging (Flagship and Fortress), the
session ratchet, Noise XX, HPKE, OPAQUE, OPRF, BBS, FROST, ECVRF, PASETO
v4.local and cb1 tokens, Shamir sharing, live media entropy, the FIPS
provider functions and zstd decompression.

## Reference

- API reference: every public member carries XML documentation, which ships
  in the package and shows in IntelliSense.
- [Changelog](https://github.com/Crdzbird/CipherBird/blob/main/bridge/bindings/cipherbird-dotnet/CipherBird/CHANGELOG.md)
  (also inside the package as `CHANGELOG.md`).
- [C ABI v4 and its status codes](https://github.com/Crdzbird/CipherBird/blob/main/docs/ABI_V4.md),
  [threat model](https://github.com/Crdzbird/CipherBird/blob/main/docs/THREAT_MODEL.md),
  [P-256 notes](https://github.com/Crdzbird/CipherBird/blob/main/docs/P256.md).
- Source: [bridge/bindings/cipherbird-dotnet](https://github.com/Crdzbird/CipherBird/tree/main/bridge/bindings/cipherbird-dotnet);
  issues: [github.com/Crdzbird/CipherBird/issues](https://github.com/Crdzbird/CipherBird/issues).
- License: MIT. The bundled engines statically link third-party libraries
  under their own licenses, listed in the packed `NOTICE` file.
