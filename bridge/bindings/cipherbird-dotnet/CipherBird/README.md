# CipherBird for .NET

Hashing, authenticated encryption, Ed25519, post-quantum and hybrid key
agreement and signatures, and composable security recipes, over the
CipherBird engine through P/Invoke.

```bash
dotnet add package CipherBird
```

| Runtime | Engine in the package |
|---|---|
| osx-arm64, osx-x64 | `runtimes/osx-<arch>/native/libcipherbird.dylib` |
| linux-x64, linux-arm64 (glibc 2.35 or later) | `runtimes/linux-<arch>/native/libcipherbird.so` |
| win-x64 | `runtimes/win-x64/native/cipherbird.dll` |

Each engine is the attested build of the repository's Engines workflow. The
runtime loads the one for the machine; set `CIPHERBIRD_LIBRARY` to the path
of another build to use that instead. Targets .NET 8 and later.

## Use

```csharp
using CipherBirdNet;

CipherBird.Init();

byte[] key = CipherBird.RandomBytes(32);
byte[] sealedBytes = CipherBird.XChaCha20Encrypt("hello"u8.ToArray(), key, Array.Empty<byte>());
byte[] opened = CipherBird.XChaCha20Decrypt(sealedBytes, key, Array.Empty<byte>());

var (publicKey, secretKey) = CipherBird.HybridKemKeygen();
var (ciphertext, sharedSecret) = CipherBird.HybridKemEncapsulate(publicKey);
byte[] same = CipherBird.HybridKemDecapsulate(ciphertext, secretKey);

byte[] envelope = CipherBird.NewRecipe(SecurityProfile.High).WithKey(key).Seal(opened);
byte[] back = CipherBird.NewRecipe(SecurityProfile.High).WithKey(key).Open(envelope);
```

A failure in the engine or in recipe validation throws `CipherBirdException`.
Its `Status` property is a `CipherBirdStatus` (`Argument`, `Verify`,
`Format`, `Unavailable`, ...; the `CIPHERBIRD_E_*` codes of the C ABI v4),
`StatusName` is the C constant's name such as `CIPHERBIRD_E_VERIFY`, and
`Message` is the engine's description. Branch on the status, not the text:

```csharp
try { CipherBird.XChaCha20Decrypt(sealedBytes, key, Array.Empty<byte>()); }
catch (CipherBirdException e) when (e.Status == CipherBirdStatus.Verify) { /* tampered or wrong key */ }
```

Checks that return a `bool` (`Ed25519Verify`, `HybridSigVerify`) return
`false` when the signature does not hold or an argument is malformed, and
throw for any other status.
`CipherBird.Version()`, `CipherBird.AbiVersion()` and `CipherBird.Features()`
describe the loaded engine; `CipherBird.Has(EngineFeature.PostQuantum)` checks
for one family.

## Recipes

A `Recipe` seals data under a `SecurityProfile` (`Balanced`, `High`,
`Maximum`): key derivation, one or more authenticated-encryption layers, an
optional signature and optional forward error correction, in a fixed order.
`ProtectionLayer`, `KeySource` and `SignatureScheme` can be subclassed with
ids 128 to 255. A built-in envelope opens in every CipherBird binding.

## Source

https://github.com/Crdzbird/CipherBird, under `bridge/bindings/cipherbird-dotnet`.
`CipherBird.Demo` runs the binding's checks and the cross-language interop
harness.
