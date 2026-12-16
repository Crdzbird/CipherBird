# cipherbird for Python

Python bindings to CipherBird, a C++20 cryptography engine with a stable C
ABI, over the standard library's `ctypes`: no compiler and no third-party
dependency. This package wraps a focused part of the engine: the hashing,
key derivation, authenticated encryption and signatures that the
cross-language recipe envelope is built from, plus the hybrid post-quantum
KEM.

This package is not on PyPI yet. Install it from the repository, as below.

## What it wraps

| Area | Functions |
|---|---|
| Engine | `init`, `version`, `abi_version`, `abi_major`, `status_name`, `random_bytes` |
| Hashing and keys | `sha256`, `hkdf_derive`, `argon2id_derive`, `argon2id_derive_bytes` |
| AEAD | `xchacha20_encrypt`/`_decrypt`, `aes256gcm_encrypt`/`_decrypt`, `committing_encrypt`/`_decrypt`, `molecular_seal_with_key`/`molecular_open_with_key` |
| Signatures | `ed25519_keygen`, `ed25519_keygen_from_seed`, `ed25519_sign`, `ed25519_verify`, `hybrid_sig_keygen`, `hybrid_sig_sign`, `hybrid_sig_verify` (Ed25519 plus ML-DSA-65) |
| Post-quantum KEM | `hybrid_kem_keygen`, `hybrid_kem_encapsulate`, `hybrid_kem_decapsulate` (X25519 plus ML-KEM-768) |
| Media | `key_from_file_deterministic`, `stego_embed`, `stego_extract`, `fec_encode`, `fec_decode` |
| Recipes | `SecurityProfile`, `recipe`, `maximum_security`, `Recipe`, the `ProtectionLayer`, `KeySource` and `SignatureScheme` extension points |

It does not wrap the rest of the engine: no BLAKE2b, BLAKE3 or SHA-512, no
X25519 or boxes, no standalone ML-KEM, ML-DSA or SLH-DSA, no sealed
messaging, sessions, Noise, HPKE, OPAQUE, BBS, FROST, BLS, vaults, keyring,
tokens or P-256. The Dart, Flutter, Node and Go bindings wrap all of those;
the Swift, .NET and JVM bindings wrap some, as their READMEs list.

## Install from the repository

Requires Python 3.10 or later on macOS or Linux.

```bash
git clone https://github.com/Crdzbird/CipherBird.git
pip install ./CipherBird/bridge/bindings/cipherbird-python
```

## How the engine is found

The package loads the engine with `ctypes` when it is imported, from the
first of:

1. the path in `CIPHERBIRD_LIBRARY`;
2. `cipherbird/_native/<os>-<arch>/libcipherbird.<ext>` inside the
   package, where `<os>` is `darwin`, `linux` or `win32`, `<arch>` is
   `arm64` or `x64` and `<ext>` is `dylib`, `so` or `dll`.

No engine is committed in this directory. Get one in any of these ways:

| Platform | Engine |
|---|---|
| macOS, Apple silicon | the attested engine committed in the repository: `bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib` |
| Linux x64 and arm64, Windows x64, Intel macOS | the release assets `libcipherbird-linux-x64.so`, `libcipherbird-linux-arm64.so`, `cipherbird-windows-x64.dll` and `libcipherbird-darwin-x64.dylib` of the CipherBird GitHub release, checked against `bridge/bindings/cipherbird/desktop_engines.sha256` |
| any | build it: `make bundle` at the repository root builds the engine and copies it into `_native/` of this package |

Then either point `CIPHERBIRD_LIBRARY` at the file, or copy it to
`cipherbird/_native/<os>-<arch>/libcipherbird.<ext>` before `pip install`,
which bundles it in the installed package.

```bash
export CIPHERBIRD_LIBRARY=$PWD/CipherBird/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib
```

## Quick start

```python
import cipherbird

cipherbird.init()
print(cipherbird.version())

key = cipherbird.random_bytes(32)
box = cipherbird.committing_encrypt(b"meet at dawn", key, b"thread 7")
print(cipherbird.committing_decrypt(box, key, b"thread 7"))

public, secret = cipherbird.hybrid_sig_keygen()
signature = cipherbird.hybrid_sig_sign(b"release 2.0.0", secret)
print(cipherbird.hybrid_sig_verify(b"release 2.0.0", signature, public))

pk, sk = cipherbird.hybrid_kem_keygen()
ciphertext, shared = cipherbird.hybrid_kem_encapsulate(pk)
print(shared == cipherbird.hybrid_kem_decapsulate(ciphertext, sk))

salt = cipherbird.random_bytes(16)
derived = cipherbird.argon2id_derive("correct horse battery staple", salt)
print(len(derived), cipherbird.sha256(b"abc").hex()[:16])
```

`examples/quickstart.py` is this program; run it with
`python3 examples/quickstart.py` once the package is installed.

Argon2id takes two costs: `ops`, the number of passes over memory (CPU
time, default 2), and `memory_bytes`, the memory each derivation fills
(default 64 MiB). Memory is what makes guessing expensive; raise it as far
as the slowest machine you support can bear. Prefer `argon2id_derive_bytes`
with a `bytearray` you clear afterwards, since a `str` cannot be wiped.

A recipe composes the protections into one envelope that opens in every
CipherBird binding with recipes, which is all of them except Android:

```python
recipe = cipherbird.maximum_security().with_passphrase("correct horse battery staple")
envelope = recipe.seal(b"secret")
assert recipe.open(envelope) == b"secret"
```

## Errors

A failed engine call raises `cipherbird.CipherBirdError`, a `RuntimeError`
with three attributes: `status`, the C ABI v4 status code (compare it with
`cipherbird.Status`: `E_ARGUMENT`, `E_VERIFY`, `E_FORMAT`,
`E_UNAVAILABLE`, `E_NOMEM`, `E_BUFFER`, `E_STATE`, `E_IO`, `E_LIMIT`,
`E_FAILED`, `E_INTERNAL`); `status_name`, such as `"CIPHERBIRD_E_VERIFY"`;
and `message`, the engine's description. A tampered ciphertext or the wrong
key is `E_VERIFY`, a key of the wrong size `E_ARGUMENT`. Signature checks
return `False` for a bad signature or a key or signature of the wrong size.

```python
try:
    cipherbird.committing_decrypt(box, cipherbird.random_bytes(32))
except cipherbird.CipherBirdError as e:
    assert e.status == cipherbird.Status.E_VERIFY
```

## Threads and secrets

The functions are safe to call from several threads at once; the engine
keeps each thread's last error separately and the binding reads it on the
calling thread. Every copy of a key or password handed to the engine is
overwritten with zeros when the call returns, and the engine wipes its own
buffers before freeing them. The bytes the functions return are ordinary
Python `bytes`, which cannot be wiped; `cipherbird.SecretBytes` holds a
secret in a `bytearray` that `wipe()` (or leaving a `with` block) clears.

## Tests

The tests import the package from this directory, so they need no
install, only an engine:

```bash
export CIPHERBIRD_LIBRARY=/path/to/libcipherbird.dylib
python3 tests/test_smoke.py
python3 tests/test_recipe.py
```

## License

MIT. See the repository `LICENSE`. The C ABI is described in
`docs/ABI_V4.md` and the engine in the repository README.
