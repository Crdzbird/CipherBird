# cipherbird for Rust

Safe Rust wrappers over the C ABI of CipherBird, a C++20 cryptography engine.
This crate wraps a focused part of the engine: the hashing, key derivation,
authenticated encryption and signatures that the cross-language recipe
envelope is built from, plus the hybrid post-quantum KEM.

This crate is not on crates.io yet. Use it from the repository, as below.

## What it wraps

| Area | Functions |
|---|---|
| Engine | `init`, `version`, `abi_version`, `abi_major`, `status_name`, `random_bytes` |
| Hashing and keys | `sha256`, `hkdf_derive`, `argon2id_derive`, `argon2id_derive_bytes` |
| AEAD | `xchacha20_encrypt`/`_decrypt`, `aes256gcm_encrypt`/`_decrypt`, `committing_encrypt`/`_decrypt`, `molecular_seal_with_key`/`molecular_open_with_key` |
| Signatures | `ed25519_keygen`, `ed25519_keygen_from_seed`, `ed25519_sign`, `ed25519_verify`, `hybrid_sig_keygen`, `hybrid_sig_sign`, `hybrid_sig_verify` (Ed25519 plus ML-DSA-65) |
| Post-quantum KEM | `hybrid_kem_keygen`, `hybrid_kem_encapsulate`, `hybrid_kem_decapsulate` (X25519 plus ML-KEM-768) |
| Media | `key_from_file_deterministic`, `stego_embed`, `stego_extract`, `fec_encode`, `fec_decode` |
| Recipes | `SecurityProfile`, `recipe`, `maximum_security`, `Recipe`, and the `ProtectionLayer`, `KeySource` and `SignatureScheme` traits |
| Secrets | `Secret` (wiped on drop), `wipe` |

It does not wrap the rest of the engine: no BLAKE2b, BLAKE3 or SHA-512, no
X25519 or boxes, no standalone ML-KEM, ML-DSA or SLH-DSA, no sealed
messaging, sessions, Noise, HPKE, OPAQUE, BBS, FROST, BLS, vaults, keyring,
tokens or P-256. The Dart, Flutter, Node and Go bindings wrap all of those;
the Swift, .NET and JVM bindings wrap some, as their READMEs list.

## Install from the repository

Requires Rust 1.70 or later on macOS or Linux.

```toml
[dependencies]
cipherbird = { git = "https://github.com/Crdzbird/CipherBird" }
```

or, with the repository checked out next to your project:

```toml
[dependencies]
cipherbird = { path = "../CipherBird/bridge/bindings/cipherbird-rust" }
```

## How the engine is found

The crate links the engine dynamically. `build.rs` takes the first of:

1. the file `CIPHERBIRD_LIBRARY` names;
2. `libcipherbird.<ext>` or `libcipherbird_c.<ext>` in the directory
   `CIPHERBIRD_LIB_DIR` names, for example `build/release` after a local
   engine build;
3. `native/<os>-<arch>/libcipherbird.<ext>` in this crate, where `<os>` is
   `darwin` or `linux` and `<arch>` is `arm64` or `x64`; `make bundle` at
   the repository root fills it.

If none exists, the build stops and names the path it tried. The build adds
an rpath to its output directory, so `cargo run` and `cargo test` load the
engine with no library path set. A program you ship elsewhere carries the
engine beside it and sets its own rpath.

Where to get an engine:

| Platform | Engine |
|---|---|
| macOS, Apple silicon | the attested engine committed in the repository: `bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib` |
| Linux x64 and arm64, Intel macOS | the release assets `libcipherbird-linux-x64.so`, `libcipherbird-linux-arm64.so` and `libcipherbird-darwin-x64.dylib` of the CipherBird GitHub release, checked against `bridge/bindings/cipherbird/desktop_engines.sha256` |
| any | build it: `make bundle` at the repository root |

```bash
export CIPHERBIRD_LIBRARY=$PWD/CipherBird/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib
```

## Quick start

```rust
use cipherbird::{status, Secret};

fn main() -> Result<(), cipherbird::Error> {
    cipherbird::init();
    println!("engine {}", cipherbird::version());

    let key = Secret::new(cipherbird::random_bytes(32)?);
    let sealed = cipherbird::committing_encrypt(b"meet at dawn", &key, b"thread 7")?;
    let opened = cipherbird::committing_decrypt(&sealed, &key, b"thread 7")?;
    println!("{}", String::from_utf8_lossy(&opened));

    let (public, secret) = cipherbird::hybrid_sig_keygen();
    let signature = cipherbird::hybrid_sig_sign(b"release 2.0.0", &secret)?;
    println!("{}", cipherbird::hybrid_sig_verify(b"release 2.0.0", &signature, &public));

    let (pk, sk) = cipherbird::hybrid_kem_keygen();
    let (ciphertext, shared) = cipherbird::hybrid_kem_encapsulate(&pk)?;
    println!("{}", shared == cipherbird::hybrid_kem_decapsulate(&ciphertext, &sk)?);

    let salt = cipherbird::random_bytes(16)?;
    let derived = cipherbird::argon2id_derive("correct horse", &salt, 32, 3, 128 << 20)?;
    println!("{} bytes", derived.len());

    let recipe = cipherbird::maximum_security().with_passphrase("correct horse");
    let envelope = recipe.seal(b"secret").expect("seal");
    assert_eq!(recipe.open(&envelope).expect("open"), b"secret");

    let wrong = cipherbird::random_bytes(32)?;
    let err = cipherbird::committing_decrypt(&sealed, &wrong, b"thread 7").unwrap_err();
    assert_eq!(err.status, status::E_VERIFY);
    println!("{}: {}", err.status_name, err.message);
    Ok(())
}
```

This is `examples/quickstart.rs`: `cargo run --example quickstart`.

Argon2id takes two costs: `ops`, the number of passes over memory (CPU
time), and `memory_bytes`, the memory each derivation fills (here 128 MiB).
Memory is what makes guessing expensive; raise it as far as the slowest
machine you support can bear. The recipe profiles use 2 passes over 64 MiB
(`Balanced`), 3 over 256 MiB (`High`) and 4 over 512 MiB (`Maximum`).

## Errors

A failed engine call returns `cipherbird::Error`, which carries `status`,
the C ABI v4 status code (compare it with the constants in
`cipherbird::status`: `E_ARGUMENT`, `E_VERIFY`, `E_FORMAT`,
`E_UNAVAILABLE`, `E_NOMEM`, `E_BUFFER`, `E_STATE`, `E_IO`, `E_LIMIT`,
`E_FAILED`, `E_INTERNAL`); `status_name`, such as `"CIPHERBIRD_E_VERIFY"`;
and `message`, the engine's description. A tampered ciphertext or the wrong
key is `E_VERIFY`, a key of the wrong size `E_ARGUMENT`. Signature checks
return `false` for a bad signature or a key or signature of the wrong size.
`Error` implements `std::error::Error` and converts into `String`.

## Threads and secrets

Every function is safe to call from several threads at once; the engine
keeps each thread's last error separately and the crate reads it on the
calling thread. Copies of keys and passwords handed to the engine are wiped
when the call returns, and the engine wipes its own buffers before freeing
them. Keep keys in `Secret`, which wipes its bytes when dropped, or call
`cipherbird::wipe` on a buffer you own.

## Tests

```bash
export CIPHERBIRD_LIBRARY=/path/to/libcipherbird.dylib
cargo test
cargo run --example smoke
cargo run --example recipe
cargo run --example quickstart
```

## License

MIT. The C ABI is described in `docs/ABI_V4.md` of the repository and the
engine in the repository README. API documentation: `cargo doc --open`.
