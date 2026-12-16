# cipherbird for Ruby

Ruby bindings to CipherBird, a C++20 cryptography engine with a stable C ABI,
over the `ffi` gem. This gem wraps a focused part of the engine: the
hashing, key derivation, authenticated encryption and signatures that the
cross-language recipe envelope is built from, plus the hybrid post-quantum
KEM.

This gem is not on RubyGems yet. Install it from the repository, as below.

## What it wraps

| Area | Methods |
|---|---|
| Engine | `init`, `version`, `abi_version`, `abi_major`, `status_name`, `random_bytes` |
| Hashing and keys | `sha256`, `hkdf_derive`, `argon2id_derive` |
| AEAD | `xchacha20_encrypt`/`_decrypt`, `aes256gcm_encrypt`/`_decrypt`, `committing_encrypt`/`_decrypt`, `molecular_seal_with_key`/`molecular_open_with_key` |
| Signatures | `ed25519_keygen`, `ed25519_keygen_from_seed`, `ed25519_sign`, `ed25519_verify`, `hybrid_sig_keygen`, `hybrid_sig_sign`, `hybrid_sig_verify` (Ed25519 plus ML-DSA-65) |
| Post-quantum KEM | `hybrid_kem_keygen`, `hybrid_kem_encapsulate`, `hybrid_kem_decapsulate` (X25519 plus ML-KEM-768) |
| Media | `key_from_file_deterministic`, `stego_embed`, `stego_extract`, `fec_encode`, `fec_decode` |
| Recipes | `SecurityProfile`, `recipe`, `maximum_security`, `Recipe`, and the `ProtectionLayer`, `KeySource` and `SignatureScheme` base classes |
| Secrets | `Secret` |

It does not wrap the rest of the engine: no BLAKE2b, BLAKE3 or SHA-512, no
X25519 or boxes, no standalone ML-KEM, ML-DSA or SLH-DSA, no sealed
messaging, sessions, Noise, HPKE, OPAQUE, BBS, FROST, BLS, vaults, keyring,
tokens or P-256. The Dart, Flutter, Node and Go bindings wrap all of those;
the Swift, .NET and JVM bindings wrap some, as their READMEs list.

## Install from the repository

Requires Ruby 3.0 or later and the `ffi` gem, on macOS or Linux.

```bash
git clone https://github.com/Crdzbird/CipherBird.git
cd CipherBird/bridge/bindings/cipherbird-ruby
gem build cipherbird.gemspec
gem install ./cipherbird-*.gem
```

With Bundler, point at the repository instead:

```ruby
gem 'cipherbird', git: 'https://github.com/Crdzbird/CipherBird.git', glob: 'bridge/bindings/cipherbird-ruby/*.gemspec'
```

## How the engine is found

The gem loads the engine when it is required, from the first of:

1. the path in `CIPHERBIRD_LIBRARY`;
2. `lib/cipherbird/native/<os>-<arch>/libcipherbird.<ext>` inside the gem,
   where `<os>` is `darwin`, `linux` or `win32`, `<arch>` is `arm64` or
   `x64` and `<ext>` is `dylib`, `so` or `dll`.

No engine is committed in this directory. Get one in any of these ways:

| Platform | Engine |
|---|---|
| macOS, Apple silicon | the attested engine committed in the repository: `bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib` |
| Linux x64 and arm64, Intel macOS | the release assets `libcipherbird-linux-x64.so`, `libcipherbird-linux-arm64.so` and `libcipherbird-darwin-x64.dylib` of the CipherBird GitHub release, checked against `bridge/bindings/cipherbird/desktop_engines.sha256` |
| any | build it: `make bundle` at the repository root builds the engine and copies it into `lib/cipherbird/native/` |

Then either point `CIPHERBIRD_LIBRARY` at the file, or copy it into
`lib/cipherbird/native/<os>-<arch>/` before `gem build`, which packs it
into the gem.

```bash
export CIPHERBIRD_LIBRARY=$PWD/CipherBird/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib
```

## Quick start

```ruby
require 'cipherbird'

CipherBird.init
puts CipherBird.version

key = CipherBird::Secret.new(CipherBird.random_bytes(32))
box = CipherBird.committing_encrypt('meet at dawn', key.bytes, 'thread 7')
puts CipherBird.committing_decrypt(box, key.bytes, 'thread 7')

public_key, secret_key = CipherBird.hybrid_sig_keygen
signature = CipherBird.hybrid_sig_sign('release 2.0.0', secret_key)
puts CipherBird.hybrid_sig_verify('release 2.0.0', signature, public_key)

pk, sk = CipherBird.hybrid_kem_keygen
ciphertext, shared = CipherBird.hybrid_kem_encapsulate(pk)
puts shared == CipherBird.hybrid_kem_decapsulate(ciphertext, sk)

salt = CipherBird.random_bytes(16)
derived = CipherBird.argon2id_derive('correct horse', salt, ops: 3, memory_bytes: 128 * 1024 * 1024)
puts derived.bytesize

recipe = CipherBird.maximum_security.with_passphrase('correct horse')
envelope = recipe.seal('secret')
puts recipe.open(envelope)

begin
  CipherBird.committing_decrypt(box, CipherBird.random_bytes(32), 'thread 7')
rescue CipherBird::Error => e
  puts e.status == CipherBird::Status::E_VERIFY
  puts e.message
end
key.wipe
```

This is `examples/quickstart.rb`: `ruby examples/quickstart.rb` once the
gem is installed, or `ruby -Ilib examples/quickstart.rb` from this
directory.

Argon2id takes two costs: `ops:`, the number of passes over memory (CPU
time, default 2), and `memory_bytes:`, the memory each derivation fills
(default 64 MiB; here 128 MiB). Memory is what makes guessing expensive;
raise it as far as the slowest machine you support can bear. The recipe
profiles use 2 passes over 64 MiB (`BALANCED`), 3 over 256 MiB (`HIGH`) and
4 over 512 MiB (`MAXIMUM`).

## Errors

A failed engine call raises `CipherBird::Error`, a `RuntimeError` with
`status`, the C ABI v4 status code (compare it with `CipherBird::Status`:
`E_ARGUMENT`, `E_VERIFY`, `E_FORMAT`, `E_UNAVAILABLE`, `E_NOMEM`,
`E_BUFFER`, `E_STATE`, `E_IO`, `E_LIMIT`, `E_FAILED`, `E_INTERNAL`);
`status_name`, such as `"CIPHERBIRD_E_VERIFY"`; and `engine_message`, the
engine's description (`message` is the two joined). A tampered ciphertext
or the wrong key is `E_VERIFY`, a key of the wrong size `E_ARGUMENT`.
Signature checks return `false` for a bad signature or a key or signature of
the wrong size.

## Threads and secrets

The engine keeps each thread's last error separately and the gem reads it
on the calling thread, so the methods are safe to call from several
threads. Every copy of a key or password handed to the engine is overwritten
with zeros when the call returns, and the engine wipes its own buffers
before freeing them. Ruby strings cannot be reliably wiped; keep keys in
`CipherBird::Secret`, whose `wipe` overwrites its bytes and makes later
reads raise.

## Tests

The tests load the gem from `lib/`, so they need no install, only an engine:

```bash
export CIPHERBIRD_LIBRARY=/path/to/libcipherbird.dylib
ruby -Ilib test/smoke.rb
ruby -Ilib test/recipe.rb
ruby -Ilib examples/quickstart.rb
```

## License

MIT. The C ABI is described in `docs/ABI_V4.md` of the repository and the
engine in the repository README.
