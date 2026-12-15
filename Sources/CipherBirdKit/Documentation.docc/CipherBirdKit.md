# ``CipherBirdKit``

Hashes, password hashing, authenticated encryption, classical and
post-quantum signatures and key exchange, BLS and protection recipes, from
Swift, over the CipherBird engine.

## Overview

Every operation is a static function of ``CipherBird`` that takes and
returns `Data`, throws ``CipherBirdError`` with the engine's C ABI v4 status
on failure, and returns secret keys as ``SecretBytes``, which overwrite
themselves with zeros when released. Byte arguments accept any
`ContiguousBytes`: `Data`, `[UInt8]` or a ``SecretBytes``.

```swift
import CipherBirdKit

let key = try CipherBird.symKeygen()
let sealed = try CipherBird.xchacha20Encrypt(Data("hello".utf8), key: key)
let opened = try CipherBird.xchacha20Decrypt(sealed, key: key)
```

Add the package product `CipherBird` to your target and `import
CipherBirdKit`. The import also re-exports the engine's C module,
`CipherBird`, so every `cipherbird_*` C function is available for the
families the Swift API does not wrap yet. The guide, with recipes for each
task, is the package's `Sources/CipherBirdKit/README.md`.

All functions are safe to call from any thread at once. The stateful
objects (``SecretStreamEncryptor``, ``SecretStreamDecryptor`` and
``CipherBirdRecipe``) are for one thread or task at a time.

## Topics

### The engine

- ``CipherBird``
- ``CipherBird/initialize()``
- ``CipherBird/version``
- ``CipherBird/abiVersion``
- ``CipherBird/features``
- ``EngineFeature``

### Errors

- ``CipherBirdError``
- ``CipherBirdStatus``

### Keys and secrets

- ``SecretBytes``
- ``KeyPair``
- ``Encapsulation``
- ``CipherBird/randomBytes(_:)``
- ``CipherBird/secureEqual(_:_:)``

### Hashes, MACs and key derivation

- ``CipherBird/sha256(_:)``
- ``CipherBird/sha512(_:)``
- ``CipherBird/blake2b(_:key:)``
- ``CipherBird/blake3(_:length:)``
- ``CipherBird/blake3Keyed(_:key:length:)``
- ``CipherBird/blake3DeriveKey(context:ikm:length:)``
- ``CipherBird/hmacSha256(_:key:)``
- ``CipherBird/hmacSha256Verify(_:mac:key:)``
- ``CipherBird/hmacSha512(_:key:)``
- ``CipherBird/hmacSha512Verify(_:mac:key:)``
- ``CipherBird/hkdfDerive(_:salt:info:length:)``
- ``CipherBird/hkdfExtract(_:salt:)``
- ``CipherBird/hkdfExpand(_:info:length:)``

### Password hashing

- ``CipherBird/argon2idHashStr(_:ops:mem:)-(String,_,_)``
- ``CipherBird/argon2idVerifyStr(_:phc:)-(String,_)``
- ``CipherBird/argon2idDerive(_:salt:length:ops:mem:)-(String,_,_,_,_)``
- ``CipherBird/argon2idHashStr(_:ops:mem:)-(ContiguousBytes,_,_)``
- ``CipherBird/argon2idVerifyStr(_:phc:)-(ContiguousBytes,_)``
- ``CipherBird/argon2idDerive(_:salt:length:ops:mem:)-(ContiguousBytes,_,_,_,_)``
- ``CipherBird/argon2idDefaultOps``
- ``CipherBird/argon2idDefaultMem``

### Authenticated encryption

- ``CipherBird/symKeygen()``
- ``CipherBird/xchacha20Encrypt(_:key:aad:)``
- ``CipherBird/xchacha20Decrypt(_:key:aad:)``
- ``CipherBird/aes256gcmAvailable``
- ``CipherBird/aes256gcmEncrypt(_:key:aad:)``
- ``CipherBird/aes256gcmDecrypt(_:key:aad:)``
- ``CipherBird/committingEncrypt(_:key:aad:)``
- ``CipherBird/committingDecrypt(_:key:aad:)``

### Streaming encryption

- ``SecretStreamEncryptor``
- ``SecretStreamDecryptor``
- ``SecretStreamChunk``
- ``SecretStreamTag``

### Signatures

- ``CipherBird/ed25519Keygen()``
- ``CipherBird/ed25519KeygenFromSeed(_:)``
- ``CipherBird/ed25519Sign(_:secretKey:)``
- ``CipherBird/ed25519Verify(_:signature:publicKey:)``
- ``CipherBird/mlDsaKeygen(_:)``
- ``CipherBird/mlDsaSign(_:secretKey:level:)``
- ``CipherBird/mlDsaVerify(_:signature:publicKey:level:)``
- ``CipherBird/slhDsaKeygen(_:hash:)``
- ``CipherBird/slhDsaSign(_:secretKey:level:hash:)``
- ``CipherBird/slhDsaVerify(_:signature:publicKey:level:hash:)``
- ``CipherBird/hybridSigKeygen()``
- ``CipherBird/hybridSigSign(_:secretKey:)``
- ``CipherBird/hybridSigVerify(_:signature:publicKey:)``
- ``MlDsaLevel``
- ``SlhDsaLevel``
- ``SlhDsaHash``

### Key exchange

- ``CipherBird/x25519Keygen()``
- ``CipherBird/x25519SharedSecret(secretKey:publicKey:)``
- ``CipherBird/boxKeygen()``
- ``CipherBird/boxEncrypt(_:recipientPublicKey:senderSecretKey:)``
- ``CipherBird/boxDecrypt(_:senderPublicKey:recipientSecretKey:)``
- ``CipherBird/sealedboxEncrypt(_:recipientPublicKey:)``
- ``CipherBird/sealedboxDecrypt(_:recipientPublicKey:recipientSecretKey:)``

### Post-quantum and hybrid key encapsulation

- ``CipherBird/mlKemKeygen(_:)``
- ``CipherBird/mlKemEncapsulate(publicKey:level:)``
- ``CipherBird/mlKemDecapsulate(ciphertext:secretKey:level:)``
- ``CipherBird/hybridKemKeygen()``
- ``CipherBird/hybridKemEncapsulate(publicKey:)``
- ``CipherBird/hybridKemDecapsulate(ciphertext:secretKey:)``
- ``CipherBird/sntrupX25519Keygen()``
- ``CipherBird/sntrupX25519Encapsulate(publicKey:)``
- ``CipherBird/sntrupX25519Decapsulate(ciphertext:secretKey:)``
- ``CipherBird/xwingKeygen()``
- ``CipherBird/xwingKeypairFromSeed(_:)``
- ``CipherBird/xwingEncapsulate(publicKey:)``
- ``CipherBird/xwingDecapsulate(ciphertext:secretKey:)``
- ``MlKemLevel``

### BLS aggregate signatures

- ``CipherBird/blsKeygen()``
- ``CipherBird/blsKeygenFromIkm(_:)``
- ``CipherBird/blsSign(_:secretKey:)``
- ``CipherBird/blsVerify(_:signature:publicKey:)``
- ``CipherBird/blsAggregate(_:)``
- ``CipherBird/blsAggregateVerify(messages:publicKeys:signature:)``

### Protection recipes

- ``CipherBirdRecipe``
- ``CipherBird/recipe(_:)``
- ``CipherBird/maximumSecurity()``
- ``SecurityProfile``
- ``FecScheme``
- ``SignatureAlgorithm``
- ``ProtectionLayer``
- ``XChaCha20Layer``
- ``Aes256GcmLayer``
- ``CommittingLayer``
- ``MolecularLayer``
- ``CascadeLayer``
- ``KeySource``
- ``RawKeySource``
- ``PassphraseKeySource``
- ``KeyFileSource``
- ``KeyBytesSource``
- ``SignatureScheme``
- ``Ed25519Signature``
- ``HybridSignature``
