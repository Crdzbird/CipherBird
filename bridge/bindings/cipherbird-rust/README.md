# cipherbird for Rust

Safe Rust wrappers over the C ABI of CipherBird, a C++20 cryptography engine.
This crate wraps a focused part of the engine: the hashing, key derivation,
authenticated encryption and signatures that the cross-language recipe
envelope is built from, plus the hybrid post-quantum KEM.

## What it wraps

| Area | Functions |
|---|---|
| Engine | `init`, `version`, `abi_version`, `abi_major`, `status_name`, `random_bytes`, `true_random_bytes`, `true_random_available` |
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

## Install

```bash
cargo add cipherbird
```

Rust 1.70 or later. The engine comes with the crate:

| System | Needs |
|---|---|
| macOS, Apple silicon and Intel | macOS 12 or later |
| Linux x64 and arm64 | glibc 2.35 or later, so not Alpine |
| Windows x64 | Windows 10 or later |

The engine of each system is a crate of its own, `cipherbird-engine-<system>`,
and Cargo builds only the one you compile for. The engines are built and
attested by the Engines workflow of the repository; nothing is compiled from
C++ or downloaded by the build script.

On macOS and Linux the engine is linked into your program, which then needs no
CipherBird file. Linux needs the C++ runtime to link, which the `g++` package
installs, and `libstdc++` to run. On Windows the program loads
`cipherbird.dll`: `cargo run` and `cargo test` find it, and to ship the program
copy the DLL next to the executable, from
`target/<profile>/build/cipherbird-*/out/`.

To use the repository instead of crates.io, which has the engines for macOS
and Linux:

```toml
[dependencies]
cipherbird = { git = "https://github.com/Crdzbird/CipherBird" }
```

## Using your own engine

The build script links the first of:

1. the shared library `CIPHERBIRD_LIBRARY` names;
2. `libcipherbird.<ext>` or `libcipherbird_c.<ext>` in the directory
   `CIPHERBIRD_LIB_DIR` names, for example `build/release` after a local
   engine build;
3. the engine that comes with the crate.

With 1 and 2 the engine is linked dynamically, and the build adds an rpath to
its output directory, so `cargo run` and `cargo test` find it. A program you
ship elsewhere carries the engine beside it and sets its own rpath. On a
system with no engine in the crate the build stops and says so.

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
cargo test
cargo run --example smoke
cargo run --example recipe
cargo run --example quickstart
```

## License

MIT. The C ABI is described in `docs/ABI_V4.md` of the repository and the
engine in the repository README. API documentation: `cargo doc --open`.
